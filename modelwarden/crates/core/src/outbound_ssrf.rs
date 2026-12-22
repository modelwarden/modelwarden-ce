//! Shared outbound SSRF IP and URL filtering for webhooks, notification
//! channels, log drains, provider probes, and extension HTTP transports
//! (Antinomy #007 Bug #6).
//!
//! Enforces two layers together so neither IP literals nor DNS rebinding can
//! bypass the filter:
//! 1. [`validate_outbound_url`] / [`validate_outbound_host`] check schemes,
//!    known cloud-metadata hostnames, and IP literals (because `reqwest`
//!    bypasses custom DNS resolvers for literal IP URLs).
//! 2. [`SsrfGuardResolver`] implements [`reqwest::dns::Resolve`] so every DNS
//!    resolution is validated post-DNS immediately before TCP connect,
//!    preventing TOCTOU DNS rebinding to metadata, link-local, unspecified, or
//!    private addresses.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use reqwest::dns::{Addrs, Name, Resolve, Resolving};

/// Outbound SSRF policy tier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutboundSsrfPolicy {
    /// For provider probes and local/LAN extension hooks: unconditionally
    /// rejects cloud metadata (`169.254.0.0/16`, `168.63.129.16`, `fe80::/10`),
    /// unspecified (`0.0.0.0/8`, `::`), multicast/broadcast/reserved, and
    /// non-local DNS names resolving to loopback/link-local/unspecified, while
    /// allowing explicitly configured loopback or LAN IP literals/hosts.
    Standard,
    /// For external webhooks, notification channels, and HTTP log drains:
    /// rejects all [`Self::Standard`] targets PLUS RFC 1918 / CGNAT / ULA
    /// private ranges (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`,
    /// `100.64.0.0/10`, `fc00::/7`) and any non-loopback hostname resolving to
    /// loopback or private ranges. Explicit literal loopback (`127.0.0.1`,
    /// `[::1]`, `localhost`) remains permitted for local self-hosted receivers.
    WebhookOrDrain,
    /// Strict public-only egress: rejects all non-global IPs including
    /// loopback and private ranges even as literals.
    StrictPublic,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OutboundSsrfError {
    InvalidUrl(&'static str),
    BlockedHost(&'static str),
    BlockedIp(IpAddr),
    ResolutionFailed,
}

impl std::fmt::Display for OutboundSsrfError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidUrl(reason) => write!(f, "invalid outbound URL: {reason}"),
            Self::BlockedHost(reason) => {
                write!(f, "outbound host blocked by SSRF policy: {reason}")
            }
            Self::BlockedIp(ip) => write!(f, "outbound IP {ip} blocked by SSRF policy"),
            Self::ResolutionFailed => write!(f, "outbound host DNS resolution failed"),
        }
    }
}

impl std::error::Error for OutboundSsrfError {}

/// Known cloud-provider metadata hostnames that are unconditionally blocked.
const METADATA_HOSTS: &[&str] = &[
    "metadata.google.internal",
    "metadata.goog",
    "metadata.azure.com",
    "instance-data",
    "instance-data.ec2.internal",
];

fn normalize_host(host: &str) -> String {
    let trimmed = host.trim();
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .unwrap_or(trimmed);
    unbracketed.trim_end_matches('.').to_ascii_lowercase()
}

fn is_explicit_loopback_hostname(host: &str) -> bool {
    let normalized = normalize_host(host);
    normalized == "localhost" || normalized.ends_with(".localhost")
}

fn is_metadata_hostname(host: &str) -> bool {
    let normalized = normalize_host(host);
    METADATA_HOSTS
        .iter()
        .any(|blocked| normalized == *blocked || normalized.ends_with(&format!(".{blocked}")))
}

/// Extract an embedded IPv4 address using the shared egress canonicalizer
/// (IPv4-mapped `::ffff:0:0/96`, well-known NAT64 `64:ff9b::/96`, canonical
/// `/96` local-use NAT64 `64:ff9b:1::/96`, 6to4 `2002::/16`, Teredo
/// `2001:0000::/32`, and deprecated IPv4-compatible `::a.b.c.d`).
fn extract_embedded_ipv4(v6: Ipv6Addr) -> Option<Ipv4Addr> {
    match crate::egress::canonicalize_ip(IpAddr::V6(v6)) {
        IpAddr::V4(v4) => Some(v4),
        IpAddr::V6(_) => None,
    }
}

fn is_always_forbidden_v4(v4: Ipv4Addr) -> bool {
    let [a, b, c, d] = v4.octets();
    // 0.0.0.0/8 ("this network" / unspecified)
    a == 0
        // 169.254.0.0/16 (link-local, AWS/GCP/Azure IMDS 169.254.169.254, ECS 169.254.170.2)
        || (a == 169 && b == 254)
        // 168.63.129.16 (Azure WireServer / metadata)
        || (a == 168 && b == 63 && c == 129 && d == 16)
        // 100.100.100.200 (Alibaba Cloud IMDS)
        || (a == 100 && b == 100 && c == 100 && d == 200)
        // Special-purpose non-global IPv4 blocks (TEST-NET-1/2/3, 192.0.0.0/24, 198.18.0.0/15, MCAST-TEST-NET)
        || crate::egress::is_special_non_global_v4(v4)
        // Multicast (224.0.0.0/4) and reserved/broadcast (240.0.0.0/4)
        || a >= 224
}

fn is_private_v4(v4: Ipv4Addr) -> bool {
    let [a, b, _, _] = v4.octets();
    v4.is_private()
        // Shared Address Space / CGNAT (100.64.0.0/10, RFC 6598)
        || (a == 100 && (64..=127).contains(&b))
        // Benchmarking (198.18.0.0/15)
        || (a == 198 && (b == 18 || b == 19))
}

fn is_always_forbidden_v6(v6: Ipv6Addr) -> bool {
    if let Some(v4) = extract_embedded_ipv4(v6)
        && is_always_forbidden_v4(v4)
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
        // fe80::/10 link-local unicast
        || (seg[0] & 0xffc0) == 0xfe80
        // fec0::/10 deprecated site-local
        || (seg[0] & 0xffc0) == 0xfec0
        // RFC 8215 NAT64 local-use 64:ff9b:1::/48 — block entire /48 regardless of embedded IPv4 bits
        || (seg[0] == 0x0064 && seg[1] == 0xff9b && seg[2] == 0x0001)
        // RFC 3849 documentation prefix 2001:db8::/32
        || (seg[0] == 0x2001 && seg[1] == 0x0db8)
        // RFC 6666 discard prefix 100::/64
        || (seg[0] == 0x0100 && seg[1] == 0 && seg[2] == 0 && seg[3] == 0)
}

fn is_private_v6(v6: Ipv6Addr) -> bool {
    if let Some(v4) = extract_embedded_ipv4(v6) {
        return is_private_v4(v4);
    }
    // fc00::/7 Unique Local Addresses (ULA, including fd00::/8)
    (v6.segments()[0] & 0xfe00) == 0xfc00
}

fn is_loopback_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => {
            v6.is_loopback() || extract_embedded_ipv4(v6).is_some_and(|v4| v4.is_loopback())
        }
    }
}

fn is_always_forbidden_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_always_forbidden_v4(v4),
        IpAddr::V6(v6) => is_always_forbidden_v6(v6),
    }
}

fn is_private_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_private_v4(v4),
        IpAddr::V6(v6) => is_private_v6(v6),
    }
}

/// Check whether `ip` is permitted when reached via `host` (which may be a
/// literal IP or a DNS name) under `policy`.
pub fn check_outbound_ip(
    host: &str,
    ip: IpAddr,
    policy: OutboundSsrfPolicy,
) -> Result<(), OutboundSsrfError> {
    if is_always_forbidden_ip(ip) {
        return Err(OutboundSsrfError::BlockedIp(ip));
    }
    let host_is_literal = normalize_host(host).parse::<IpAddr>().is_ok();
    let host_is_loopback_name = is_explicit_loopback_hostname(host);

    match policy {
        OutboundSsrfPolicy::Standard => {
            // Non-local DNS names must not rebind onto loopback.
            if is_loopback_ip(ip) && !host_is_literal && !host_is_loopback_name {
                return Err(OutboundSsrfError::BlockedIp(ip));
            }
            Ok(())
        }
        OutboundSsrfPolicy::WebhookOrDrain => {
            if is_private_ip(ip) {
                return Err(OutboundSsrfError::BlockedIp(ip));
            }
            if is_loopback_ip(ip) && !host_is_literal && !host_is_loopback_name {
                return Err(OutboundSsrfError::BlockedIp(ip));
            }
            Ok(())
        }
        OutboundSsrfPolicy::StrictPublic => {
            if is_private_ip(ip) || is_loopback_ip(ip) {
                return Err(OutboundSsrfError::BlockedIp(ip));
            }
            Ok(())
        }
    }
}

/// Validate a bare hostname or IP literal (e.g., an SMTP relay host) against
/// `policy` before connection.
pub fn validate_outbound_host(
    host: &str,
    policy: OutboundSsrfPolicy,
) -> Result<(), OutboundSsrfError> {
    let normalized = normalize_host(host);
    if normalized.is_empty() {
        return Err(OutboundSsrfError::InvalidUrl("empty host"));
    }
    if is_metadata_hostname(&normalized) {
        return Err(OutboundSsrfError::BlockedHost("cloud metadata host"));
    }
    if let Ok(ip) = normalized.parse::<IpAddr>() {
        check_outbound_ip(&normalized, ip, policy)?;
    } else if policy == OutboundSsrfPolicy::StrictPublic
        && is_explicit_loopback_hostname(&normalized)
    {
        return Err(OutboundSsrfError::BlockedHost("loopback host"));
    }
    Ok(())
}

/// Validate an outbound HTTP(S) URL against `policy` before issuing a request.
///
/// Must be paired with [`SsrfGuardResolver`] on the [`reqwest::Client`] so
/// DNS-resolved addresses are checked post-DNS as well as IP literals.
pub fn validate_outbound_url(
    raw_url: &str,
    policy: OutboundSsrfPolicy,
) -> Result<(), OutboundSsrfError> {
    let parsed = reqwest::Url::parse(raw_url.trim())
        .map_err(|_| OutboundSsrfError::InvalidUrl("malformed URL"))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(OutboundSsrfError::InvalidUrl(
            "scheme must be http or https",
        ));
    }
    let host = parsed
        .host_str()
        .ok_or(OutboundSsrfError::InvalidUrl("missing host"))?;
    validate_outbound_host(host, policy)
}

/// Parse a `host:port` (or `[ipv6]:port`) endpoint string into `(host, port)`.
/// Rejects URL schemes, paths, userinfo, unbracketed IPv6 literals, and port 0.
pub fn parse_host_port(endpoint: &str) -> Result<(&str, u16), OutboundSsrfError> {
    let trimmed = endpoint.trim();
    if trimmed.is_empty()
        || trimmed.contains("://")
        || trimmed.contains('/')
        || trimmed.contains('@')
    {
        return Err(OutboundSsrfError::InvalidUrl("expected host:port"));
    }
    let (host, port_str) = if let Some(rest) = trimmed.strip_prefix('[') {
        let (addr, tail) = rest
            .split_once(']')
            .ok_or(OutboundSsrfError::InvalidUrl("unclosed IPv6 bracket"))?;
        let port_str = tail
            .strip_prefix(':')
            .ok_or(OutboundSsrfError::InvalidUrl("missing port"))?;
        (addr, port_str)
    } else {
        let (host, port_str) = trimmed
            .rsplit_once(':')
            .ok_or(OutboundSsrfError::InvalidUrl("missing port"))?;
        if host.contains(':') {
            return Err(OutboundSsrfError::InvalidUrl("bracket IPv6 literals"));
        }
        (host, port_str)
    };
    if host.is_empty() {
        return Err(OutboundSsrfError::InvalidUrl("empty host"));
    }
    let port: u16 = port_str
        .parse()
        .ok()
        .filter(|port| *port != 0)
        .ok_or(OutboundSsrfError::InvalidUrl("invalid port"))?;
    Ok((host, port))
}

/// Validate a pre-resolved slice of socket addresses against `policy` for
/// `host`, failing closed if the list is empty or if ANY address is forbidden.
pub fn validate_resolved_addrs(
    host: &str,
    addrs: &[SocketAddr],
    policy: OutboundSsrfPolicy,
) -> Result<(), OutboundSsrfError> {
    validate_outbound_host(host, policy)?;
    if addrs.is_empty() {
        return Err(OutboundSsrfError::ResolutionFailed);
    }
    for addr in addrs {
        check_outbound_ip(host, addr.ip(), policy)?;
    }
    Ok(())
}

/// Validate `host` against `policy`, resolve `(host, port)` via the system
/// resolver, and verify EVERY returned IP against `policy` before returning
/// the validated socket addresses.
///
/// Non-HTTP callers (UDP syslog drains, SMTP relays) MUST connect/send using
/// one of the returned validated [`SocketAddr`] values (passing `host`
/// separately for TLS SNI / certificate validation) so no second unguarded DNS
/// lookup can rebind to a forbidden IP.
pub async fn resolve_and_validate_socket_addrs(
    host: &str,
    port: u16,
    policy: OutboundSsrfPolicy,
) -> Result<Vec<SocketAddr>, OutboundSsrfError> {
    validate_outbound_host(host, policy)?;
    let normalized = normalize_host(host);
    if let Ok(ip) = normalized.parse::<IpAddr>() {
        check_outbound_ip(host, ip, policy)?;
        return Ok(vec![SocketAddr::new(ip, port)]);
    }
    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((normalized.as_str(), port))
        .await
        .map_err(|_| OutboundSsrfError::ResolutionFailed)?
        .collect();
    validate_resolved_addrs(host, &addrs, policy)?;
    Ok(addrs)
}

/// Post-DNS SSRF-filtering resolver for `reqwest::ClientBuilder::dns_resolver`.
///
/// Resolves via the system resolver and rejects the lookup if ANY returned IP
/// violates `policy` for the requested hostname, eliminating DNS-rebinding
/// TOCTOU windows between pre-flight check and TCP connect.
#[derive(Debug, Clone, Copy)]
pub struct SsrfGuardResolver {
    policy: OutboundSsrfPolicy,
}

impl SsrfGuardResolver {
    pub const fn new(policy: OutboundSsrfPolicy) -> Self {
        Self { policy }
    }
}

impl Resolve for SsrfGuardResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let host = name.as_str().to_owned();
        let policy = self.policy;
        Box::pin(async move {
            if let Err(error) = validate_outbound_host(&host, policy) {
                return Err(Box::new(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    error.to_string(),
                ))
                    as Box<dyn std::error::Error + Send + Sync>);
            }
            let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), 0))
                .await
                .map_err(|error| Box::new(error) as Box<dyn std::error::Error + Send + Sync>)?
                .collect();
            if addrs.is_empty() {
                return Err(Box::new(io::Error::new(
                    io::ErrorKind::AddrNotAvailable,
                    "DNS lookup returned no addresses",
                ))
                    as Box<dyn std::error::Error + Send + Sync>);
            }
            for addr in &addrs {
                if let Err(error) = check_outbound_ip(&host, addr.ip(), policy) {
                    return Err(Box::new(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        error.to_string(),
                    ))
                        as Box<dyn std::error::Error + Send + Sync>);
                }
            }
            let iter: Addrs = Box::new(addrs.into_iter());
            Ok(iter)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_cloud_metadata_link_local_and_unspecified_across_all_policies() {
        let forbidden_urls = [
            "http://169.254.169.254/latest/meta-data/",
            "http://169.254.170.2/v2/credentials",
            "http://168.63.129.16/machine/?comp=goalstate",
            "http://[fe80::1]/",
            "http://[::ffff:169.254.169.254]/latest/meta-data/",
            "http://[::ffff:168.63.129.16]/",
            "http://[::169.254.169.254]/latest/meta-data/",
            "http://[::168.63.129.16]/",
            "http://[::0.0.0.2]/",
            "http://[64:ff9b::169.254.169.254]/",
            "http://[64:ff9b:1::169.254.169.254]/",
            "http://0.0.0.0:8080/",
            "http://0.1.2.3/",
            "http://[::]:8080/",
            "http://224.0.0.1/",
            "http://[ff02::1]/",
            "http://metadata.google.internal/computeMetadata/v1/",
            "http://metadata.goog/",
            "https://metadata.azure.com/",
        ];
        for policy in [
            OutboundSsrfPolicy::Standard,
            OutboundSsrfPolicy::WebhookOrDrain,
            OutboundSsrfPolicy::StrictPublic,
        ] {
            for url in forbidden_urls {
                assert!(
                    validate_outbound_url(url, policy).is_err(),
                    "expected {url} blocked under {policy:?}"
                );
            }
        }
    }

    #[test]
    fn webhook_or_drain_blocks_private_ranges_and_rebound_dns_but_allows_explicit_loopback_and_public()
     {
        for blocked in [
            "http://10.0.0.1/hook",
            "http://172.16.0.1/hook",
            "http://192.168.1.50/hook",
            "http://100.64.0.1/hook",
            "http://[fd00::1]/hook",
            "http://[::ffff:10.0.0.1]/hook",
            "http://[::10.0.0.1]/hook",
            "http://[::172.16.0.1]/hook",
            "http://[::192.168.1.1]/hook",
            "http://[::100.64.0.1]/hook",
            "http://[64:ff9b::192.168.1.1]/hook",
        ] {
            assert!(
                validate_outbound_url(blocked, OutboundSsrfPolicy::WebhookOrDrain).is_err(),
                "expected {blocked} blocked for webhook/drain"
            );
            assert!(
                validate_outbound_url(blocked, OutboundSsrfPolicy::Standard).is_ok(),
                "expected {blocked} allowed for local/LAN provider standard policy"
            );
        }

        // Explicit literal loopback is permitted for local receivers / test harnesses
        // under Standard and WebhookOrDrain, blocked under StrictPublic.
        for loopback in [
            "http://127.0.0.1:8080/hook",
            "http://[::1]:8080/hook",
            "http://localhost:8080/hook",
        ] {
            assert!(validate_outbound_url(loopback, OutboundSsrfPolicy::Standard).is_ok());
            assert!(validate_outbound_url(loopback, OutboundSsrfPolicy::WebhookOrDrain).is_ok());
            assert!(validate_outbound_url(loopback, OutboundSsrfPolicy::StrictPublic).is_err());
        }

        // DNS rebinding: an external hostname resolving to loopback or private IP MUST fail.
        assert!(
            check_outbound_ip(
                "evil.example.test",
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                OutboundSsrfPolicy::Standard,
            )
            .is_err()
        );
        assert!(
            check_outbound_ip(
                "evil.example.test",
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                OutboundSsrfPolicy::WebhookOrDrain,
            )
            .is_err()
        );
        assert!(
            check_outbound_ip(
                "evil.example.test",
                IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)),
                OutboundSsrfPolicy::WebhookOrDrain,
            )
            .is_err()
        );
        assert!(
            check_outbound_ip(
                "hooks.example.test",
                IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
                OutboundSsrfPolicy::WebhookOrDrain,
            )
            .is_ok()
        );
    }

    #[test]
    fn ipv4_compatible_ipv6_matches_ipv4_ssrf_invariants_without_breaking_ipv6_loopback() {
        // Explicit IPv6 loopback (`::1`) must remain loopback-allowed under
        // Standard and WebhookOrDrain, never misclassified as `0.0.0.1`.
        let v6_loopback = IpAddr::V6(Ipv6Addr::LOCALHOST);
        assert!(check_outbound_ip("::1", v6_loopback, OutboundSsrfPolicy::Standard).is_ok());
        assert!(check_outbound_ip("::1", v6_loopback, OutboundSsrfPolicy::WebhookOrDrain).is_ok());
        assert!(
            check_outbound_ip("localhost", v6_loopback, OutboundSsrfPolicy::WebhookOrDrain).is_ok()
        );
        assert!(check_outbound_ip("::1", v6_loopback, OutboundSsrfPolicy::StrictPublic).is_err());
        assert!(
            check_outbound_ip(
                "evil.example.test",
                v6_loopback,
                OutboundSsrfPolicy::Standard
            )
            .is_err()
        );
        assert!(
            check_outbound_ip(
                "evil.example.test",
                v6_loopback,
                OutboundSsrfPolicy::WebhookOrDrain,
            )
            .is_err()
        );

        // IPv4-compatible `::127.0.0.1` must be treated as loopback: blocked on
        // DNS rebinding and under StrictPublic.
        let compat_loopback: IpAddr = "::127.0.0.1".parse().unwrap();
        assert!(
            check_outbound_ip(
                "evil.example.test",
                compat_loopback,
                OutboundSsrfPolicy::Standard,
            )
            .is_err()
        );
        assert!(
            check_outbound_ip(
                "evil.example.test",
                compat_loopback,
                OutboundSsrfPolicy::WebhookOrDrain,
            )
            .is_err()
        );
        assert!(
            validate_outbound_url(
                "http://[::127.0.0.1]/hook",
                OutboundSsrfPolicy::StrictPublic
            )
            .is_err()
        );

        // Deterministic seeded property sweep: every IPv4 address embedded via
        // IPv4-compatible (`::a.b.c.d`) or IPv4-mapped (`::ffff:a.b.c.d`) MUST
        // yield the exact same allow/deny verdict as the raw IPv4 address for
        // non-0.0.0.0 / non-0.0.0.1 inputs across all 3 policies!
        let mut state: u64 = 0xA007_0006_CAFE_BABE;
        let next_u32 = |s: &mut u64| -> u32 {
            let mut x = *s;
            x ^= x >> 12;
            x ^= x << 25;
            x ^= x >> 27;
            *s = x;
            (x.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 32) as u32
        };
        let fixed_samples = [
            Ipv4Addr::new(169, 254, 169, 254),
            Ipv4Addr::new(168, 63, 129, 16),
            Ipv4Addr::new(10, 0, 0, 1),
            Ipv4Addr::new(172, 16, 4, 2),
            Ipv4Addr::new(192, 168, 1, 9),
            Ipv4Addr::new(100, 64, 0, 1),
            Ipv4Addr::new(127, 0, 0, 1),
            Ipv4Addr::new(127, 1, 2, 3),
            Ipv4Addr::new(0, 0, 0, 2),
            Ipv4Addr::new(224, 0, 0, 1),
            Ipv4Addr::new(93, 184, 216, 34),
        ];
        for i in 0..256usize {
            let v4 = if i < fixed_samples.len() {
                fixed_samples[i]
            } else {
                let raw = next_u32(&mut state);
                let cand = Ipv4Addr::from(raw);
                if cand == Ipv4Addr::UNSPECIFIED || cand == Ipv4Addr::new(0, 0, 0, 1) {
                    Ipv4Addr::new(0, 0, 0, 2)
                } else {
                    cand
                }
            };
            let [a, b, c, d] = v4.octets();
            let compat = Ipv6Addr::new(
                0,
                0,
                0,
                0,
                0,
                0,
                u16::from_be_bytes([a, b]),
                u16::from_be_bytes([c, d]),
            );
            let mapped = v4.to_ipv6_mapped();
            for policy in [
                OutboundSsrfPolicy::Standard,
                OutboundSsrfPolicy::WebhookOrDrain,
                OutboundSsrfPolicy::StrictPublic,
            ] {
                for host in ["external.example.test", "127.0.0.1"] {
                    let expected = check_outbound_ip(host, IpAddr::V4(v4), policy).is_ok();
                    assert_eq!(
                        check_outbound_ip(host, IpAddr::V6(compat), policy).is_ok(),
                        expected,
                        "seed=0xA007_0006_CAFE_BABE iter={i} v4={v4} compat={compat} host={host} policy={policy:?}"
                    );
                    assert_eq!(
                        check_outbound_ip(host, IpAddr::V6(mapped), policy).is_ok(),
                        expected,
                        "seed=0xA007_0006_CAFE_BABE iter={i} v4={v4} mapped={mapped} host={host} policy={policy:?}"
                    );
                }
            }
        }
    }

    #[tokio::test]
    async fn parse_host_port_and_resolve_and_validate_enforce_ssrf_fail_closed() {
        assert_eq!(
            parse_host_port("127.0.0.1:514").unwrap(),
            ("127.0.0.1", 514)
        );
        assert_eq!(parse_host_port("[::1]:514").unwrap(), ("::1", 514));
        assert_eq!(
            parse_host_port("logs.example.test:5514").unwrap(),
            ("logs.example.test", 5514)
        );
        for bad in [
            "",
            "127.0.0.1",
            "127.0.0.1:0",
            "::1:514",
            "http://127.0.0.1:514",
        ] {
            assert!(parse_host_port(bad).is_err(), "expected {bad:?} invalid");
        }

        // Literal loopback resolves directly and validates under WebhookOrDrain.
        let addrs =
            resolve_and_validate_socket_addrs("127.0.0.1", 514, OutboundSsrfPolicy::WebhookOrDrain)
                .await
                .unwrap();
        assert_eq!(
            addrs,
            vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 514)]
        );

        // Metadata / private / IPv4-compatible literals fail closed.
        for blocked in [
            "169.254.169.254",
            "::169.254.169.254",
            "168.63.129.16",
            "::168.63.129.16",
            "10.0.0.1",
            "::10.0.0.1",
            "fe80::1",
            "metadata.google.internal",
        ] {
            assert!(
                resolve_and_validate_socket_addrs(blocked, 514, OutboundSsrfPolicy::WebhookOrDrain)
                    .await
                    .is_err(),
                "expected {blocked} blocked"
            );
        }

        // Mixed resolved set with one forbidden IP fails the whole lookup.
        let mixed = [
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)), 587),
            SocketAddr::new(IpAddr::V6("::169.254.169.254".parse().unwrap()), 587),
        ];
        assert!(
            validate_resolved_addrs(
                "smtp.example.test",
                &mixed,
                OutboundSsrfPolicy::WebhookOrDrain
            )
            .is_err()
        );
    }

    #[test]
    fn blocks_rfc8215_nat64_local_use_6to4_teredo_and_special_ranges() {
        for blocked in [
            // RFC 8215 local-use NAT64 64:ff9b:1::/48 regardless of embedded IPv4 bit position
            "http://[64:ff9b:1:a9fe:a9fe::]/",
            "http://[64:ff9b:1:a9fe:a9fe::808:808]/",
            "http://[64:ff9b:1:cafe::169.254.169.254]/",
            "http://[64:ff9b:1::8.8.8.8]/",
            "http://[64:ff9b:1::169.254.169.254]/",
            // 6to4 and Teredo embedding IMDS 169.254.169.254
            "http://[2002:a9fe:a9fe::]/",
            "http://[2002:a9fe:a9fe::1]/",
            "http://[2001:0000::5601:5601]/",
            // Special-purpose / documentation / discard / extra IMDS
            "http://100.100.100.200/",
            "http://[fd00:ec2::254]/",
            "http://192.0.2.1/",
            "http://198.51.100.1/",
            "http://203.0.113.1/",
            "http://[2001:db8::1]/",
            "http://[100::1]/",
        ] {
            for policy in [
                OutboundSsrfPolicy::Standard,
                OutboundSsrfPolicy::WebhookOrDrain,
                OutboundSsrfPolicy::StrictPublic,
            ] {
                assert!(
                    validate_outbound_url(blocked, policy).is_err(),
                    "expected {blocked} blocked under {policy:?}"
                );
            }
        }
        // Benign public IPv4 / IPv6 controls remain allowed.
        for allowed in [
            "https://93.184.216.34/hook",
            "https://[2606:2800:220:1:248:1893:25c8:1946]/hook",
        ] {
            for policy in [
                OutboundSsrfPolicy::Standard,
                OutboundSsrfPolicy::WebhookOrDrain,
                OutboundSsrfPolicy::StrictPublic,
            ] {
                assert!(
                    validate_outbound_url(allowed, policy).is_ok(),
                    "expected {allowed} allowed under {policy:?}"
                );
            }
        }
    }
}
