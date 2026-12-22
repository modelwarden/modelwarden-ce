//! Unified Trust-Zone outbound connector factory, post-DNS IP-pinning validator,
//! and I052-safe transport error formatter (Antinomy #013).
//!
//! All outbound HTTP/HTTPS/WS/WSS/SMTP connectors share one canonical IP and
//! host classifier, one DNS-pinning `reqwest::dns::Resolve` implementation,
//! `.no_proxy()` by default (opting into an explicit operator-configured
//! `proxy.egress_proxy` only), `reqwest::redirect::Policy::none()`, mandatory
//! `connect_timeout`, and per-generation dynamic `rustls::ClientConfig` (PQC
//! `X25519MLKEM768` + `ring` + OS native roots).

use std::collections::HashMap;
use std::error::Error as _;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, OnceLock, RwLock};
use std::time::Duration;

use async_trait::async_trait;
use reqwest::Url;
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use tokio::net::TcpStream;
use tokio_rustls::rustls::pki_types::CertificateDer;

/// Mandatory default TCP connect timeout for outbound clients when no shorter
/// or explicit connect timeout is supplied.
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Upper bound on cached pooled clients per `ClientFactory` generation to avoid
/// unbounded growth while eliminating single-slot thrashing.
const MAX_CACHED_CLIENTS: usize = 64;

/// Outbound trust class governing scheme, syntactic host, and post-DNS IP rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TrustZone {
    /// Public internet HTTPS-only targets (`portal_url`, `heartbeat_endpoint`,
    /// `models.dev`, official GitHub/GitLab/Linear, default ChatGPT OAuth).
    /// Blocks ALL non-global IPs post-DNS (loopback, RFC1918, CGNAT, ULA,
    /// IMDS/link-local, NAT64, `::ffff:*`, `0.0.0.0/8`, multicast, docs).
    PublicStrict,
    /// Operator-configured endpoints (LLM providers, Judges, GHE/self-hosted
    /// GitLab/Gitea, log drains, webhooks, uptime, custom OAuth, remote wrapper).
    /// Unconditionally blocks IMDS/link-local (`169.254.0.0/16`, `fe80::/10`,
    /// `fd00:ec2::254`, `100.100.100.200`), `0.0.0.0/8`, multicast, and
    /// self-loopback listener `(ip, port)` post-DNS; allows operator-configured
    /// loopback and LAN targets cleanly.
    OperatorEndpoint,
    /// Localhost-only targets (HTTP extensions, OAuth callback).
    /// Strictly loopback-pinned post-DNS and blocks self-loopback listener port.
    LocalLoopback,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EgressError {
    #[error("invalid URL: {0}")]
    InvalidUrl(String),
    #[error("disallowed scheme '{0}'")]
    DisallowedScheme(String),
    #[error("URL must not contain userinfo")]
    UserInfoNotAllowed,
    #[error("URL must include a host")]
    MissingHost,
    #[error("destination host is disallowed: {0}")]
    DisallowedHost(String),
    #[error("destination IP is disallowed: {0}")]
    DisallowedIp(String),
    #[error("destination resolves to the proxy's own listener")]
    SelfListenerBlocked,
    #[error("DNS resolution failed: {0}")]
    DnsFailed(String),
    #[error("TCP connect failed: {0}")]
    ConnectFailed(String),
    #[error("HTTP client construction failed: {0}")]
    ClientBuild(String),
}

// ---------------------------------------------------------------------------
// Canonical IP & Host Classification
// ---------------------------------------------------------------------------

/// Canonicalize an [`IpAddr`] so IPv4-mapped IPv6 (`::ffff:a.b.c.d`),
/// NAT64 well-known (`64:ff9b::/96`), NAT64 local-use (`64:ff9b:1::/48`),
/// 6to4 (`2002::/16`), and deprecated IPv4-compatible IPv6 (`::a.b.c.d`,
/// excluding `::` and `::1`) receive the exact same verdict as their
/// underlying IPv4 address across every IP classifier.
pub fn canonicalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return IpAddr::V4(v4);
            }
            if let Some(v4) = extract_nat64_well_known_v4(&v6) {
                return IpAddr::V4(v4);
            }
            if let Some(v4) = extract_nat64_local_v4(&v6) {
                return IpAddr::V4(v4);
            }
            if let Some(v4) = extract_6to4_v4(&v6) {
                return IpAddr::V4(v4);
            }
            if let Some(v4) = extract_teredo_v4(&v6) {
                return IpAddr::V4(v4);
            }
            // Deprecated IPv4-compatible IPv6 `::a.b.c.d` (keep `::` and `::1` as IPv6).
            if !v6.is_unspecified() && !v6.is_loopback() {
                let segs = v6.segments();
                if segs[0..6] == [0, 0, 0, 0, 0, 0] {
                    return IpAddr::V4(Ipv4Addr::new(
                        (segs[6] >> 8) as u8,
                        (segs[6] & 0xff) as u8,
                        (segs[7] >> 8) as u8,
                        (segs[7] & 0xff) as u8,
                    ));
                }
            }
            IpAddr::V6(v6)
        }
    }
}

/// Extract embedded IPv4 from RFC 6052 well-known NAT64 prefix `64:ff9b::/96`.
pub fn extract_nat64_well_known_v4(v6: &Ipv6Addr) -> Option<Ipv4Addr> {
    let s = v6.segments();
    if s[0] == 0x0064 && s[1] == 0xff9b && s[2] == 0 && s[3] == 0 && s[4] == 0 && s[5] == 0 {
        Some(Ipv4Addr::new(
            (s[6] >> 8) as u8,
            (s[6] & 0xff) as u8,
            (s[7] >> 8) as u8,
            (s[7] & 0xff) as u8,
        ))
    } else {
        None
    }
}

/// Extract embedded IPv4 from RFC 8215 local-use NAT64 `64:ff9b:1::/48` ONLY
/// when segments 3..=5 are zero (canonical `/96` tail form). Non-zero middle
/// segments (which may carry RFC 6052 `/48`, `/56`, `/64`, or `/80` embeddings
/// or decoy low-32 bits such as `64:ff9b:1:a9fe:a9fe::808:808`) return `None`
/// here and are unconditionally blocked by [`is_ambiguous_nat64_local_v6`].
fn extract_nat64_local_v4(v6: &Ipv6Addr) -> Option<Ipv4Addr> {
    let s = v6.segments();
    if s[0] == 0x0064 && s[1] == 0xff9b && s[2] == 0x0001 && s[3] == 0 && s[4] == 0 && s[5] == 0 {
        Some(Ipv4Addr::new(
            (s[6] >> 8) as u8,
            (s[6] & 0xff) as u8,
            (s[7] >> 8) as u8,
            (s[7] & 0xff) as u8,
        ))
    } else {
        None
    }
}

/// True for any RFC 8215 `64:ff9b:1::/48` address whose middle segments 3..=5
/// are non-zero (preventing wrong-bit extraction or spoofed low-32 decoys).
#[inline]
fn is_ambiguous_nat64_local_v6(v6: &Ipv6Addr) -> bool {
    let s = v6.segments();
    s[0] == 0x0064 && s[1] == 0xff9b && s[2] == 0x0001 && (s[3] != 0 || s[4] != 0 || s[5] != 0)
}

/// Extract embedded IPv4 from 6to4 (`2002::/16`, bits 16..48).
fn extract_6to4_v4(v6: &Ipv6Addr) -> Option<Ipv4Addr> {
    let s = v6.segments();
    if s[0] == 0x2002 {
        Some(Ipv4Addr::new(
            (s[1] >> 8) as u8,
            (s[1] & 0xff) as u8,
            (s[2] >> 8) as u8,
            (s[2] & 0xff) as u8,
        ))
    } else {
        None
    }
}

/// Extract embedded IPv4 from Teredo (`2001:0000::/32`, bitwise-inverted low 32 bits).
fn extract_teredo_v4(v6: &Ipv6Addr) -> Option<Ipv4Addr> {
    let s = v6.segments();
    if s[0] == 0x2001 && s[1] == 0x0000 {
        Some(Ipv4Addr::new(
            (!s[6] >> 8) as u8,
            (!s[6] & 0xff) as u8,
            (!s[7] >> 8) as u8,
            (!s[7] & 0xff) as u8,
        ))
    } else {
        None
    }
}

/// RFC 6598 CGNAT (`100.64.0.0/10`).
pub fn is_cgnat_v4(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    o[0] == 100 && (o[1] & 0b1100_0000) == 64
}

/// RFC 5737 / RFC 2544 / RFC 6890 documentation, benchmark, and IETF reserved IPv4 blocks.
pub fn is_special_non_global_v4(v4: Ipv4Addr) -> bool {
    matches!(
        v4.octets(),
        // 192.0.0.0/24 (IETF protocol assignments) & 192.0.2.0/24 (TEST-NET-1)
        [192, 0, 0 | 2, _]
            // 198.18.0.0/15 (benchmarking)
            | [198, 18 | 19, _, _]
            // 198.51.100.0/24 (TEST-NET-2)
            | [198, 51, 100, _]
            // 203.0.113.0/24 (TEST-NET-3)
            | [203, 0, 113, _]
            // 233.252.0.0/24 (MCAST-TEST-NET)
            | [233, 252, 0, _]
    )
}

/// Cloud Instance Metadata Service (IMDS) and link-local IP ranges, blocked
/// unconditionally across ALL trust zones (including `OperatorEndpoint`).
pub fn is_imds_or_link_local_ip(ip: IpAddr) -> bool {
    match canonicalize_ip(ip) {
        IpAddr::V4(v4) => {
            // 169.254.0.0/16 (AWS/GCP/Azure/DO/Oracle IMDS 169.254.169.254, ECS 169.254.170.2)
            v4.is_link_local()
                // Azure WireServer / internal platform endpoint 168.63.129.16
                || v4 == Ipv4Addr::new(168, 63, 129, 16)
                // Alibaba Cloud IMDS 100.100.100.200
                || v4.octets() == [100, 100, 100, 200]
        }
        IpAddr::V6(v6) => {
            // fe80::/10 link-local or AWS IPv6 IMDS fd00:ec2::254
            v6.is_unicast_link_local() || v6 == Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254)
        }
    }
}

/// IPs blocked unconditionally across ALL trust zones: IMDS/link-local,
/// `0.0.0.0/8` ("this network"/unspecified), IPv6 `::`, multicast, broadcast,
/// and reserved `240.0.0.0/4`.
pub fn is_unconditionally_blocked_ip(ip: IpAddr) -> bool {
    if is_imds_or_link_local_ip(ip) {
        return true;
    }
    if let IpAddr::V6(raw_v6) = ip
        && is_ambiguous_nat64_local_v6(&raw_v6)
    {
        return true;
    }
    match canonicalize_ip(ip) {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            o[0] == 0 // 0.0.0.0/8
                || v4.is_multicast()
                || v4.is_broadcast()
                || o[0] >= 240 // 240.0.0.0/4 reserved
        }
        IpAddr::V6(v6) => v6.is_unspecified() || v6.is_multicast(),
    }
}

/// Returns `true` if `ip` is NOT a globally routable public unicast IP.
/// Every such IP is blocked in [`TrustZone::PublicStrict`].
pub fn is_non_global_ip(ip: IpAddr) -> bool {
    if is_unconditionally_blocked_ip(ip) {
        return true;
    }
    // Check raw IPv6 transition prefixes before/alongside canonicalization:
    // NAT64 (`64:ff9b::/96` and `64:ff9b:1::/48`), 6to4 (`2002::/16`), Teredo (`2001::/32`),
    // deprecated IPv4-compatible (`::a.b.c.d`), IPv4-mapped (`::ffff:0:0/96`),
    // discard (`100::/64`), doc (`2001:db8::/32`), ULA (`fc00::/7`).
    if let IpAddr::V6(raw_v6) = ip {
        let s = raw_v6.segments();
        if raw_v6.to_ipv4_mapped().is_some()
            || (s[0] == 0x0064 && s[1] == 0xff9b)
            || s[0] == 0x2002
            || s[0..6] == [0, 0, 0, 0, 0, 0]
            || (s[0] == 0x2001 && s[1] == 0x0000)
            || (s[0] == 0x2001 && s[1] == 0x0db8)
            || (s[0] == 0x0100 && s[1] == 0 && s[2] == 0 && s[3] == 0)
        {
            return true;
        }
    }
    match canonicalize_ip(ip) {
        IpAddr::V4(v4) => {
            v4.is_loopback() || v4.is_private() || is_cgnat_v4(v4) || is_special_non_global_v4(v4)
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            v6.is_loopback()
                || v6.is_unique_local()
                || (s[0] == 0x2001 && s[1] == 0x0db8)
                // Site-local deprecated fec0::/10
                || (s[0] & 0xffc0) == 0xfec0
        }
    }
}

/// Returns `true` for loopback IPv4 (`127.0.0.0/8`), IPv6 (`::1`), and
/// IPv4-mapped/NAT64 loopback (`::ffff:127.0.0.1`, `64:ff9b::127.0.0.1`).
pub fn is_loopback_ip(ip: IpAddr) -> bool {
    canonicalize_ip(ip).is_loopback()
}

/// Returns `true` for operator-private or loopback IPs (excluding unconditionally
/// blocked IMDS/link-local/unspecified/multicast addresses).
pub fn is_loopback_or_private_ip(ip: IpAddr) -> bool {
    if is_unconditionally_blocked_ip(ip) {
        return false;
    }
    match canonicalize_ip(ip) {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_private() || is_cgnat_v4(v4),
        IpAddr::V6(v6) => v6.is_loopback() || v6.is_unique_local(),
    }
}

/// Normalize a DNS hostname: lowercase ASCII and strip all trailing DNS root dots.
pub fn normalize_domain(host: &str) -> String {
    host.trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

/// Known cloud metadata hostnames blocked across ALL trust zones.
pub fn is_imds_hostname(host: &str) -> bool {
    let norm = normalize_domain(host);
    matches!(
        norm.as_str(),
        "metadata.google.internal"
            | "metadata.goog"
            | "instance-data.ec2.internal"
            | "metadata.azure.internal"
    )
}

/// `localhost` and `*.localhost` (case-insensitive, trailing-dot normalized).
pub fn is_loopback_domain(host: &str) -> bool {
    let norm = normalize_domain(host);
    norm == "localhost" || norm.ends_with(".localhost")
}

/// Private, local, or metadata domains disallowed in [`TrustZone::PublicStrict`].
pub fn is_private_or_local_domain(host: &str) -> bool {
    let norm = normalize_domain(host);
    norm.is_empty()
        || is_imds_hostname(&norm)
        || is_loopback_domain(&norm)
        || norm.starts_with("localhost.")
        || norm.ends_with(".local")
        || norm.ends_with(".internal")
        || norm.ends_with(".corp")
        || norm.ends_with(".lan")
        || norm.ends_with(".home.arpa")
        || norm.ends_with(".localdomain")
}

/// Returns `true` when `url`'s host is loopback (`127.0.0.0/8`, `[::1]`,
/// `[::ffff:127.0.0.1]`, `localhost`, `*.localhost`, case-insensitive,
/// trailing-dot safe). Inspects `url.host()` directly so IPv6 `[::1]` brackets
/// are handled properly (Bug 14).
pub fn is_loopback_url_host(url: &Url) -> bool {
    match url.host() {
        Some(url::Host::Ipv4(v4)) => v4.is_loopback(),
        Some(url::Host::Ipv6(v6)) => is_loopback_ip(IpAddr::V6(v6)),
        Some(url::Host::Domain(domain)) => is_loopback_domain(domain),
        None => false,
    }
}

/// Returns `true` when `url`'s host is loopback, RFC1918/CGNAT/ULA private IP,
/// or a local/LAN/Docker hostname (single-label host like `ollama`/`vllm`, or
/// `.local`/`.lan`/`.internal`/`.corp`/`.home.arpa`/`.localdomain`/`.localhost`),
/// while unconditionally rejecting IMDS/link-local/unspecified/multicast.
pub fn is_lan_or_local_url_host(url: &Url) -> bool {
    match url.host() {
        Some(url::Host::Ipv4(v4)) => is_loopback_or_private_ip(IpAddr::V4(v4)),
        Some(url::Host::Ipv6(v6)) => is_loopback_or_private_ip(IpAddr::V6(v6)),
        Some(url::Host::Domain(domain)) => {
            let norm = normalize_domain(domain);
            if norm.is_empty() || is_imds_hostname(&norm) {
                return false;
            }
            is_loopback_domain(&norm)
                || !norm.contains('.') // Docker/Kubernetes/LAN single-label service name (e.g. `ollama`, `vllm`)
                || norm.ends_with(".local")
                || norm.ends_with(".lan")
                || norm.ends_with(".internal")
                || norm.ends_with(".corp")
                || norm.ends_with(".home.arpa")
                || norm.ends_with(".localdomain")
        }
        None => false,
    }
}

/// Check whether `ip` is permitted in `zone`.
pub fn check_ip_for_zone(ip: IpAddr, zone: TrustZone) -> Result<(), EgressError> {
    if is_unconditionally_blocked_ip(ip) {
        return Err(EgressError::DisallowedIp(
            "IMDS, link-local, unspecified, or multicast address is blocked".into(),
        ));
    }
    match zone {
        TrustZone::PublicStrict => {
            if is_non_global_ip(ip) {
                return Err(EgressError::DisallowedIp(
                    "non-global IP address is blocked in PublicStrict zone".into(),
                ));
            }
            Ok(())
        }
        TrustZone::OperatorEndpoint => Ok(()),
        TrustZone::LocalLoopback => {
            let genuine_loopback = match ip {
                IpAddr::V4(v4) => v4.is_loopback(),
                IpAddr::V6(v6) => {
                    v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
                }
            };
            if !genuine_loopback {
                return Err(EgressError::DisallowedIp(
                    "non-loopback IP address is blocked in LocalLoopback zone".into(),
                ));
            }
            Ok(())
        }
    }
}

/// Check whether `(ip, port)` matches the proxy's own listening socket.
pub fn is_self_listener_target(ip: IpAddr, port: u16, self_listener: Option<SocketAddr>) -> bool {
    let Some(listener) = self_listener else {
        return false;
    };
    if listener.port() != port {
        return false;
    }
    let target = canonicalize_ip(ip);
    let bound = canonicalize_ip(listener.ip());
    if target == bound {
        return true;
    }
    // A wildcard (`0.0.0.0` / `::`) or loopback (`127.0.0.1` / `::1`) listener
    // blocks ALL loopback addresses (IPv4, IPv6, and IPv6 transition encodings)
    // on the same port to prevent dual-stack loopback forwarding loops.
    if (bound.is_unspecified() || bound.is_loopback()) && target.is_loopback() {
        return true;
    }
    false
}

/// Check a resolved [`SocketAddr`] against `zone` and `self_listener`.
pub fn check_socket_addr_for_zone(
    addr: SocketAddr,
    zone: TrustZone,
    self_listener: Option<SocketAddr>,
) -> Result<(), EgressError> {
    check_ip_for_zone(addr.ip(), zone)?;
    if is_self_listener_target(addr.ip(), addr.port(), self_listener) {
        return Err(EgressError::SelfListenerBlocked);
    }
    Ok(())
}

/// Syntactically validate an HTTP/HTTPS URL for `zone` (also checking IP
/// literals, IMDS hostnames, and self-loopback `(ip, port)`).
pub fn validate_http_url(
    raw: &str,
    zone: TrustZone,
    self_listener: Option<SocketAddr>,
) -> Result<Url, EgressError> {
    let url = Url::parse(raw.trim()).map_err(|e| EgressError::InvalidUrl(e.to_string()))?;
    validate_parsed_url(&url, &["http", "https"], zone, self_listener)?;
    Ok(url)
}

/// Syntactically validate a WS/WSS URL for `zone`.
pub fn validate_ws_url(
    raw: &str,
    zone: TrustZone,
    self_listener: Option<SocketAddr>,
) -> Result<Url, EgressError> {
    let url = Url::parse(raw.trim()).map_err(|e| EgressError::InvalidUrl(e.to_string()))?;
    validate_parsed_url(&url, &["ws", "wss"], zone, self_listener)?;
    Ok(url)
}

fn validate_parsed_url(
    url: &Url,
    allowed_schemes: &[&str],
    zone: TrustZone,
    self_listener: Option<SocketAddr>,
) -> Result<(), EgressError> {
    let scheme = url.scheme();
    if !allowed_schemes.contains(&scheme) {
        return Err(EgressError::DisallowedScheme(scheme.to_string()));
    }
    if zone == TrustZone::PublicStrict && !matches!(scheme, "https" | "wss") {
        return Err(EgressError::DisallowedScheme(scheme.to_string()));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(EgressError::UserInfoNotAllowed);
    }
    let host = url.host().ok_or(EgressError::MissingHost)?;
    let port = url.port_or_known_default();
    match host {
        url::Host::Ipv4(v4) => {
            let ip = IpAddr::V4(v4);
            check_ip_for_zone(ip, zone)?;
            if let Some(p) = port
                && is_self_listener_target(ip, p, self_listener)
            {
                return Err(EgressError::SelfListenerBlocked);
            }
        }
        url::Host::Ipv6(v6) => {
            let ip = IpAddr::V6(v6);
            check_ip_for_zone(ip, zone)?;
            if let Some(p) = port
                && is_self_listener_target(ip, p, self_listener)
            {
                return Err(EgressError::SelfListenerBlocked);
            }
        }
        url::Host::Domain(domain) => {
            validate_domain_for_zone(domain, zone)?;
            if let Some(p) = port
                && is_loopback_domain(domain)
                && let Some(listener) = self_listener
                && listener.port() == p
                && (listener.ip().is_loopback() || listener.ip().is_unspecified())
            {
                return Err(EgressError::SelfListenerBlocked);
            }
        }
    }
    Ok(())
}

/// Validate a domain name syntactically for `zone`.
pub fn validate_domain_for_zone(domain: &str, zone: TrustZone) -> Result<(), EgressError> {
    let norm = normalize_domain(domain);
    if norm.is_empty() {
        return Err(EgressError::MissingHost);
    }
    if is_imds_hostname(&norm) {
        return Err(EgressError::DisallowedHost(
            "cloud metadata hostname is blocked".into(),
        ));
    }
    // Reject IP-formatted strings smuggled into domain checks.
    if let Ok(ip) = norm.parse::<IpAddr>() {
        return check_ip_for_zone(ip, zone);
    }
    match zone {
        TrustZone::PublicStrict => {
            if is_private_or_local_domain(&norm) {
                return Err(EgressError::DisallowedHost(
                    "local or private hostname is blocked in PublicStrict zone".into(),
                ));
            }
            Ok(())
        }
        TrustZone::OperatorEndpoint => Ok(()),
        TrustZone::LocalLoopback => {
            if !is_loopback_domain(&norm) {
                return Err(EgressError::DisallowedHost(
                    "non-loopback hostname is blocked in LocalLoopback zone".into(),
                ));
            }
            Ok(())
        }
    }
}

/// Validate an explicit `proxy.egress_proxy` URL (Bug 2).
/// Permits `http://`, `https://`, and local-DNS `socks5://` to non-IMDS hosts
/// that do not point back at ModelWarden's own listener. Remote-DNS
/// `socks5h://` is rejected because it bypasses local IP validation/pinning.
pub fn validate_egress_proxy_url(raw: &str) -> Result<Url, EgressError> {
    validate_egress_proxy_url_with_listener(raw, self_listener())
}

pub fn validate_egress_proxy_url_with_listener(
    raw: &str,
    listener: Option<SocketAddr>,
) -> Result<Url, EgressError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(EgressError::InvalidUrl(
            "egress_proxy must not be empty".into(),
        ));
    }
    let url = Url::parse(trimmed).map_err(|e| EgressError::InvalidUrl(e.to_string()))?;
    if !matches!(url.scheme(), "http" | "https" | "socks5") {
        return Err(EgressError::DisallowedScheme(url.scheme().to_string()));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(EgressError::UserInfoNotAllowed);
    }
    let port = url
        .port_or_known_default()
        .or_else(|| (url.scheme() == "socks5").then_some(1080));
    let host = url.host().ok_or(EgressError::MissingHost)?;
    match host {
        url::Host::Ipv4(v4) => {
            let ip = IpAddr::V4(v4);
            check_ip_for_zone(ip, TrustZone::OperatorEndpoint)?;
            if let Some(p) = port
                && is_self_listener_target(ip, p, listener)
            {
                return Err(EgressError::SelfListenerBlocked);
            }
        }
        url::Host::Ipv6(v6) => {
            let ip = IpAddr::V6(v6);
            check_ip_for_zone(ip, TrustZone::OperatorEndpoint)?;
            if let Some(p) = port
                && is_self_listener_target(ip, p, listener)
            {
                return Err(EgressError::SelfListenerBlocked);
            }
        }
        url::Host::Domain(domain) => {
            validate_domain_for_zone(domain, TrustZone::OperatorEndpoint)?;
            if let Some(p) = port
                && is_loopback_domain(domain)
                && let Some(bound) = listener
                && bound.port() == p
                && (bound.ip().is_loopback() || bound.ip().is_unspecified())
            {
                return Err(EgressError::SelfListenerBlocked);
            }
        }
    }
    Ok(url)
}

/// Shared Judge endpoint validator used by both `mw-proxy` and the proxy HTTP surface
/// (Bug 12): allows HTTPS (excluding IMDS/unspecified/multicast) and operator
/// LAN/loopback/Docker HTTP targets (e.g. `http://10.x:11434`, `http://ollama:11434`,
/// `http://LOCALHOST:11434`, `http://[::1]:11434`), while rejecting plaintext
/// public-internet HTTP and unconditionally blocking IMDS/link-local.
pub fn validate_judge_endpoint(endpoint: &str) -> Result<(), String> {
    let parsed = Url::parse(endpoint.trim())
        .map_err(|error| format!("invalid judge endpoint URL: {error}"))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("judge endpoint URL must not contain credentials".into());
    }
    if parsed.host().is_none() {
        return Err("judge endpoint URL must include a host".into());
    }
    // Unconditionally block IMDS, link-local, 0.0.0.0/8, multicast, metadata hostnames.
    validate_parsed_url(
        &parsed,
        &["http", "https"],
        TrustZone::OperatorEndpoint,
        self_listener(),
    )
    .map_err(|error| match error {
        EgressError::DisallowedScheme(scheme) => {
            format!("unsupported judge endpoint scheme: {scheme}")
        }
        other => format!("judge endpoint is disallowed: {other}"),
    })?;
    match parsed.scheme() {
        "https" => Ok(()),
        "http" if is_lan_or_local_url_host(&parsed) => Ok(()),
        "http" => Err("remote judge endpoints must use https".into()),
        scheme => Err(format!("unsupported judge endpoint scheme: {scheme}")),
    }
}

/// Shared OAuth `authorize_url` / `token_url` / OAuth probe target validator (Bugs 7 & 11):
/// requires HTTPS (or loopback-only `http://` for local test endpoints), rejects
/// userinfo and fragments, and unconditionally blocks IMDS/link-local/unspecified/
/// multicast and self-loopback listener targets.
pub fn validate_oauth_endpoint_url(raw: &str, label: &str) -> Result<Url, String> {
    let url = Url::parse(raw.trim()).map_err(|error| format!("invalid {label}: {error}"))?;
    if !url.username().is_empty() || url.password().is_some() {
        return Err(format!("{label} must not contain credentials"));
    }
    if url.fragment().is_some() {
        return Err(format!("{label} must not contain a fragment"));
    }
    if url.host().is_none() {
        return Err(format!("{label} must include a host"));
    }
    validate_parsed_url(
        &url,
        &["http", "https"],
        TrustZone::OperatorEndpoint,
        self_listener(),
    )
    .map_err(|error| format!("{label} is disallowed: {error}"))?;
    match url.scheme() {
        "https" => Ok(url),
        "http" if is_loopback_url_host(&url) => Ok(url),
        "http" => Err(format!(
            "{label} must use https (http is allowed only on loopback)"
        )),
        scheme => Err(format!("{label} has unsupported scheme: {scheme}")),
    }
}

// ---------------------------------------------------------------------------
// DNS-Pinning Resolver & Validated TCP Connector
// ---------------------------------------------------------------------------

/// Abstraction over async DNS resolution so property and unit tests can inject
/// deterministic/flipping DNS answers without network access.
#[async_trait]
pub trait DnsLookup: Send + Sync {
    async fn lookup(&self, host: &str) -> io::Result<Vec<IpAddr>>;
}

/// Production DNS lookup backed by `tokio::net::lookup_host`.
#[derive(Debug, Default)]
pub struct SystemDnsLookup;

#[async_trait]
impl DnsLookup for SystemDnsLookup {
    async fn lookup(&self, host: &str) -> io::Result<Vec<IpAddr>> {
        let addrs = tokio::net::lookup_host((host, 0)).await?;
        Ok(addrs.map(|sa| sa.ip()).collect())
    }
}

/// Connect-time DNS-pinning `reqwest::dns::Resolve` implementation.
///
/// Resolves each hostname ONCE, validates EVERY returned IP against `zone`
/// (plus optional `block_loopback` and `blocked_ip` for loopback/LAN
/// self-listener port protection), and hands the exact validated `SocketAddr`
/// list directly to hyper so no second lookup (DNS rebinding TOCTOU) can happen.
///
/// When an explicit `egress_proxy` is configured on a non-`LocalLoopback`
/// client, its exact hostname is validated under `OperatorEndpoint` +
/// `self_listener` so corporate LAN/loopback proxies work seamlessly even for
/// `PublicStrict` clients. Note: for tunnelled HTTP/HTTPS requests sent
/// through an explicit operator `egress_proxy`, `reqwest` delegates target
/// hostname DNS resolution to that proxy, so operators enabling `egress_proxy`
/// must enforce equivalent destination/SSRF controls on the proxy itself.
/// Remote-DNS `socks5h://` proxies are rejected by
/// [`validate_egress_proxy_url_with_listener`].
#[derive(Clone)]
pub struct PinningDnsResolver {
    zone: TrustZone,
    block_loopback: bool,
    blocked_ip: Option<IpAddr>,
    egress_proxy_host: Option<(String, Option<u16>)>,
    self_listener: Option<SocketAddr>,
    lookup: Arc<dyn DnsLookup>,
}

impl PinningDnsResolver {
    pub fn new(zone: TrustZone, block_loopback: bool, lookup: Arc<dyn DnsLookup>) -> Self {
        Self {
            zone,
            block_loopback,
            blocked_ip: None,
            egress_proxy_host: None,
            self_listener: None,
            lookup,
        }
    }

    pub fn with_blocked_ip(mut self, blocked_ip: Option<IpAddr>) -> Self {
        self.blocked_ip = blocked_ip.map(canonicalize_ip);
        self
    }

    pub fn with_egress_proxy(
        mut self,
        proxy_host: Option<(String, Option<u16>)>,
        self_listener: Option<SocketAddr>,
    ) -> Self {
        self.egress_proxy_host = proxy_host;
        self.self_listener = self_listener;
        self
    }

    pub async fn resolve_ips(&self, host: &str) -> Result<Vec<IpAddr>, EgressError> {
        let normalized = normalize_domain(host);
        let proxy_match = self
            .egress_proxy_host
            .as_ref()
            .filter(|(proxy_host, _)| *proxy_host == normalized);
        let effective_zone = if proxy_match.is_some() {
            TrustZone::OperatorEndpoint
        } else {
            self.zone
        };

        let trimmed = host.trim().trim_start_matches('[').trim_end_matches(']');
        let ips = if let Ok(ip) = trimmed.parse::<IpAddr>() {
            vec![ip]
        } else {
            validate_domain_for_zone(host, effective_zone)?;
            let resolved = self
                .lookup
                .lookup(&normalized)
                .await
                .map_err(|error| EgressError::DnsFailed(error.to_string()))?;
            if resolved.is_empty() {
                return Err(EgressError::DnsFailed(
                    "DNS lookup returned no addresses".into(),
                ));
            }
            resolved
        };
        // Fail closed if ANY returned record violates the trust zone: prevents
        // dual-record smuggling where an attacker mixes IMDS/private + public IPs.
        for &ip in &ips {
            if let Some((_, proxy_port)) = proxy_match {
                check_ip_for_zone(ip, TrustZone::OperatorEndpoint)?;
                if let Some(port) = *proxy_port
                    && is_self_listener_target(ip, port, self.self_listener)
                {
                    return Err(EgressError::SelfListenerBlocked);
                }
            } else {
                self.validate_ip(ip)?;
            }
        }
        Ok(ips)
    }

    fn validate_ip(&self, ip: IpAddr) -> Result<(), EgressError> {
        check_ip_for_zone(ip, self.zone)?;
        if self.block_loopback && is_loopback_ip(ip) {
            return Err(EgressError::SelfListenerBlocked);
        }
        if let Some(blocked) = self.blocked_ip
            && canonicalize_ip(ip) == blocked
        {
            return Err(EgressError::SelfListenerBlocked);
        }
        Ok(())
    }
}

impl Resolve for PinningDnsResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let host = name.as_str().to_string();
        let resolver = self.clone();
        Box::pin(async move {
            let ips = resolver.resolve_ips(&host).await.map_err(|error| {
                Box::new(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    error.to_string(),
                )) as Box<dyn std::error::Error + Send + Sync>
            })?;
            let addrs: Addrs = Box::new(ips.into_iter().map(|ip| SocketAddr::new(ip, 0)));
            Ok(addrs)
        })
    }
}

/// Resolve and validate all target `(ip, port)` addresses for `host:port` once,
/// checking both `zone` and `self_listener`.
pub async fn resolve_and_validate_socket_addrs(
    host: &str,
    port: u16,
    zone: TrustZone,
    self_listener: Option<SocketAddr>,
    lookup: &dyn DnsLookup,
) -> Result<Vec<SocketAddr>, EgressError> {
    let bare = host.trim().trim_start_matches('[').trim_end_matches(']');
    let ips = if let Ok(ip) = bare.parse::<IpAddr>() {
        vec![ip]
    } else {
        validate_domain_for_zone(bare, zone)?;
        let normalized = normalize_domain(bare);
        let resolved = lookup
            .lookup(&normalized)
            .await
            .map_err(|error| EgressError::DnsFailed(error.to_string()))?;
        if resolved.is_empty() {
            return Err(EgressError::DnsFailed(
                "DNS lookup returned no addresses".into(),
            ));
        }
        resolved
    };
    let mut addrs = Vec::with_capacity(ips.len());
    for ip in ips {
        let sa = SocketAddr::new(ip, port);
        check_socket_addr_for_zone(sa, zone, self_listener)?;
        addrs.push(sa);
    }
    Ok(addrs)
}

/// DNS-pinned TCP connector for non-`reqwest` transports (`mw-wrapper` `ws://`/`wss://`,
/// etc.). Resolves DNS once, validates EVERY candidate IP against `zone` and
/// `self_listener`, and dials the exact pinned [`SocketAddr`] within `connect_timeout`.
pub async fn connect_tcp_validated(
    url: &Url,
    zone: TrustZone,
    self_listener: Option<SocketAddr>,
    connect_timeout: Duration,
) -> Result<TcpStream, EgressError> {
    connect_tcp_validated_with_lookup(url, zone, self_listener, connect_timeout, &SystemDnsLookup)
        .await
}

pub async fn connect_tcp_validated_with_lookup(
    url: &Url,
    zone: TrustZone,
    self_listener: Option<SocketAddr>,
    connect_timeout: Duration,
    lookup: &dyn DnsLookup,
) -> Result<TcpStream, EgressError> {
    validate_parsed_url(url, &["http", "https", "ws", "wss"], zone, self_listener)?;
    let host = url.host_str().ok_or(EgressError::MissingHost)?;
    let port = url
        .port_or_known_default()
        .ok_or_else(|| EgressError::InvalidUrl("URL has no port".into()))?;
    let addrs = resolve_and_validate_socket_addrs(host, port, zone, self_listener, lookup).await?;

    let mut last_err = None;
    for addr in addrs {
        match tokio::time::timeout(connect_timeout, TcpStream::connect(addr)).await {
            Ok(Ok(stream)) => return Ok(stream),
            Ok(Err(error)) => last_err = Some(error.to_string()),
            Err(_) => {
                return Err(EgressError::ConnectFailed(format!(
                    "TCP connect timed out after {}ms",
                    connect_timeout.as_millis()
                )));
            }
        }
    }
    Err(EgressError::ConnectFailed(
        last_err.unwrap_or_else(|| "no reachable validated address".into()),
    ))
}

// ---------------------------------------------------------------------------
// Centralized Trust-Zone ClientFactory
// ---------------------------------------------------------------------------

/// Specification for retrieving a pooled `reqwest::Client` from [`ClientFactory`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ClientSpec {
    pub zone: TrustZone,
    pub connect_timeout: Duration,
    pub total_timeout: Option<Duration>,
    pub pool_max_idle_per_host: usize,
    /// `None` inherits the factory's live `post_quantum_key_exchange` setting.
    /// `Some(false)` opts a single endpoint out to classical ECDHE for broken
    /// enterprise DPI middleboxes without downgrading any other connector.
    pub post_quantum_override: Option<bool>,
    /// Block loopback targets even in `OperatorEndpoint` (used when the target
    /// URL port matches the proxy's own listener port to prevent DNS rebinding
    /// into self-loopback).
    pub block_loopback: bool,
    /// Block a specific bound LAN/loopback IP (and all IPv6 transition
    /// embeddings of it) at DNS resolution time when the target URL port
    /// matches `self_listener.port()`.
    pub blocked_ip: Option<IpAddr>,
}

impl ClientSpec {
    pub fn new(zone: TrustZone) -> Self {
        Self {
            zone,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            total_timeout: None,
            pool_max_idle_per_host: 32,
            post_quantum_override: None,
            block_loopback: false,
            blocked_ip: None,
        }
    }

    pub fn with_connect_timeout(mut self, timeout: Duration) -> Self {
        self.connect_timeout = timeout.max(Duration::from_millis(100));
        self
    }

    pub fn with_total_timeout(mut self, timeout: Duration) -> Self {
        self.total_timeout = Some(timeout.max(Duration::from_millis(100)));
        self
    }

    pub fn with_timeout(self, timeout: Duration) -> Self {
        self.with_total_timeout(timeout)
    }

    pub fn with_pool_max_idle_per_host(mut self, max_idle: usize) -> Self {
        self.pool_max_idle_per_host = max_idle;
        self
    }

    pub fn with_post_quantum_override(mut self, pqc: Option<bool>) -> Self {
        self.post_quantum_override = pqc;
        self
    }

    pub fn with_post_quantum(self, pqc: Option<bool>) -> Self {
        self.with_post_quantum_override(pqc)
    }

    pub fn with_block_loopback(mut self, block: bool) -> Self {
        self.block_loopback = block;
        self
    }

    pub fn with_blocked_ip(mut self, ip: Option<IpAddr>) -> Self {
        self.blocked_ip = ip.map(canonicalize_ip);
        self
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct ClientCacheKey {
    zone: TrustZone,
    effective_pqc: bool,
    connect_timeout_ms: u64,
    total_timeout_ms: Option<u64>,
    pool_max_idle_per_host: usize,
    block_loopback: bool,
    blocked_ip: Option<IpAddr>,
}

struct FactoryState {
    post_quantum_key_exchange: bool,
    egress_proxy: Option<String>,
    self_listener: Option<SocketAddr>,
    include_native_roots: bool,
    extra_roots: Vec<CertificateDer<'static>>,
    dns_lookup: Arc<dyn DnsLookup>,
    clients: HashMap<ClientCacheKey, reqwest::Client>,
}

/// Shared, hot-reloadable outbound HTTP client factory.
///
/// Enforces across EVERY built client:
/// - `.no_proxy()` by default (explicit `egress_proxy` only when configured, never on `LocalLoopback`)
/// - `reqwest::redirect::Policy::none()`
/// - Mandatory `connect_timeout`
/// - Post-DNS IP-pinning via [`PinningDnsResolver`]
/// - Explicit per-generation `rustls::ClientConfig` (PQC `X25519MLKEM768` + `ring` + OS native roots)
pub struct ClientFactory {
    state: RwLock<FactoryState>,
}

impl Default for ClientFactory {
    fn default() -> Self {
        Self::new()
    }
}

impl ClientFactory {
    pub fn new() -> Self {
        Self {
            state: RwLock::new(FactoryState {
                post_quantum_key_exchange: crate::tls::runtime_pqc_enabled(),
                egress_proxy: None,
                self_listener: None,
                include_native_roots: true,
                extra_roots: Vec::new(),
                dns_lookup: Arc::new(SystemDnsLookup),
                clients: HashMap::new(),
            }),
        }
    }

    /// Construct an isolated factory with custom DNS lookup, roots, and settings
    /// (for deterministic unit/property testing without touching global state).
    pub fn with_options(
        post_quantum_key_exchange: bool,
        egress_proxy: Option<String>,
        self_listener: Option<SocketAddr>,
        include_native_roots: bool,
        extra_roots: Vec<CertificateDer<'static>>,
        dns_lookup: Arc<dyn DnsLookup>,
    ) -> Self {
        Self {
            state: RwLock::new(FactoryState {
                post_quantum_key_exchange,
                egress_proxy,
                self_listener,
                include_native_roots,
                extra_roots,
                dns_lookup,
                clients: HashMap::new(),
            }),
        }
    }

    /// Live-update PQC preference and optional explicit `egress_proxy`. Clears
    /// cached client pools when either changes so the next request immediately
    /// uses the new `rustls::ClientConfig` or proxy setting.
    pub fn reconfigure(&self, post_quantum_key_exchange: bool, egress_proxy: Option<String>) {
        let normalized_proxy = egress_proxy
            .map(|p| p.trim().to_string())
            .filter(|p| !p.is_empty());
        let mut guard = self
            .state
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let changed = guard.post_quantum_key_exchange != post_quantum_key_exchange
            || guard.egress_proxy != normalized_proxy;
        guard.post_quantum_key_exchange = post_quantum_key_exchange;
        guard.egress_proxy = normalized_proxy;
        if changed {
            guard.clients.clear();
        }
    }

    /// Register the proxy's own bound listener socket address so `OperatorEndpoint`
    /// and `LocalLoopback` block self-loopback/LAN SSRF against it.
    pub fn set_self_listener(&self, addr: Option<SocketAddr>) {
        let mut guard = self
            .state
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if guard.self_listener != addr {
            guard.self_listener = addr;
            guard.clients.clear();
        }
    }

    pub fn self_listener(&self) -> Option<SocketAddr> {
        self.state
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .self_listener
    }

    pub fn post_quantum_key_exchange(&self) -> bool {
        self.state
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .post_quantum_key_exchange
    }

    pub fn egress_proxy(&self) -> Option<String> {
        self.state
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .egress_proxy
            .clone()
    }

    /// Retrieve or build a pooled `reqwest::Client` matching `spec`.
    pub fn client(&self, spec: ClientSpec) -> Result<reqwest::Client, EgressError> {
        let (key, egress_proxy, self_listener, include_native_roots, extra_roots, dns_lookup) = {
            let guard = self
                .state
                .read()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let effective_pqc = spec
                .post_quantum_override
                .unwrap_or(guard.post_quantum_key_exchange);
            let key = ClientCacheKey {
                zone: spec.zone,
                effective_pqc,
                connect_timeout_ms: spec.connect_timeout.as_millis().min(u64::MAX as u128) as u64,
                total_timeout_ms: spec
                    .total_timeout
                    .map(|d| d.as_millis().min(u64::MAX as u128) as u64),
                pool_max_idle_per_host: spec.pool_max_idle_per_host,
                block_loopback: spec.block_loopback,
                blocked_ip: spec.blocked_ip.map(canonicalize_ip),
            };
            if let Some(existing) = guard.clients.get(&key) {
                return Ok(existing.clone());
            }
            (
                key,
                guard.egress_proxy.clone(),
                guard.self_listener,
                guard.include_native_roots,
                guard.extra_roots.clone(),
                Arc::clone(&guard.dns_lookup),
            )
        };

        let tls_config = crate::tls::build_client_config(
            key.effective_pqc,
            include_native_roots,
            &extra_roots,
            vec![b"h2".to_vec(), b"http/1.1".to_vec()],
        )
        .map_err(EgressError::ClientBuild)?;

        // Validate explicit egress_proxy (if any) BEFORE building the resolver
        // so the proxy hostname resolves under OperatorEndpoint + self_listener
        // even when `spec.zone == TrustZone::PublicStrict` (Defect #3).
        let validated_proxy = if spec.zone != TrustZone::LocalLoopback
            && let Some(ref proxy_url) = egress_proxy
        {
            let parsed = validate_egress_proxy_url_with_listener(proxy_url, self_listener)?;
            let proxy_host = parsed.host_str().map(normalize_domain);
            let proxy_port = parsed
                .port_or_known_default()
                .or_else(|| (parsed.scheme() == "socks5").then_some(1080));
            Some((proxy_url.clone(), proxy_host.map(|h| (h, proxy_port))))
        } else {
            None
        };

        let resolver = PinningDnsResolver::new(spec.zone, spec.block_loopback, dns_lookup)
            .with_blocked_ip(spec.blocked_ip)
            .with_egress_proxy(
                validated_proxy
                    .as_ref()
                    .and_then(|(_, host_port)| host_port.clone()),
                self_listener,
            );
        let mut builder = reqwest::Client::builder()
            // Bug 2: NEVER silently inherit ambient HTTP_PROXY/HTTPS_PROXY/ALL_PROXY.
            .no_proxy()
            // Bug 3: NEVER follow redirects automatically on outbound clients.
            .redirect(reqwest::redirect::Policy::none())
            // Bug 13: Mandatory connect timeout.
            .connect_timeout(spec.connect_timeout)
            .pool_max_idle_per_host(spec.pool_max_idle_per_host)
            // Evict idle pooled sockets before upstream NATs/proxies drop them
            // silently, and probe idle HTTP/2 streams with keepalive pings.
            .pool_idle_timeout(Some(Duration::from_secs(30)))
            .http2_keep_alive_interval(Some(Duration::from_secs(15)))
            .http2_keep_alive_timeout(Duration::from_secs(10))
            .http2_keep_alive_while_idle(true)
            // Bug 1: Connect-time DNS-pinning validator.
            .dns_resolver(Arc::new(resolver))
            // Bugs 8 & 9: Explicit per-generation pure-rustls ClientConfig (PQC + OS native roots).
            .use_preconfigured_tls(tls_config);

        if let Some(total) = spec.total_timeout {
            builder = builder.timeout(total);
        }

        // Apply explicit operator egress_proxy ONLY when configured and NEVER for LocalLoopback.
        if let Some((proxy_url, _)) = validated_proxy {
            let proxy = reqwest::Proxy::all(&proxy_url)
                .map_err(|error| EgressError::ClientBuild(format_reqwest_error(error)))?;
            builder = builder.proxy(proxy);
        }

        let client = builder
            .build()
            .map_err(|error| EgressError::ClientBuild(format_reqwest_error(error)))?;

        let mut guard = self
            .state
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        // Check again in case a concurrent thread inserted or reconfigured.
        let current_pqc = spec
            .post_quantum_override
            .unwrap_or(guard.post_quantum_key_exchange);
        if current_pqc == key.effective_pqc
            && guard.egress_proxy == egress_proxy
            && guard.self_listener == self_listener
        {
            if guard.clients.len() >= MAX_CACHED_CLIENTS {
                guard.clients.clear();
            }
            guard.clients.insert(key, client.clone());
        }
        Ok(client)
    }

    /// Validate `raw_url` for `spec.zone` (including IP literals and self-listener
    /// protection) and return a matching client that ALSO blocks loopback and
    /// LAN-bound `self_listener` DNS rebinding whenever the URL targets the
    /// proxy's own listening port.
    pub fn client_for_url(
        &self,
        raw_url: &str,
        mut spec: ClientSpec,
    ) -> Result<(Url, reqwest::Client), EgressError> {
        let listener = self.self_listener();
        let url = validate_http_url(raw_url, spec.zone, listener)?;
        if let Some(bound) = listener
            && url.port_or_known_default() == Some(bound.port())
        {
            let bound_canon = canonicalize_ip(bound.ip());
            if bound_canon.is_unspecified() {
                spec.block_loopback = true;
            } else if bound_canon.is_loopback() {
                spec.block_loopback = true;
                spec.blocked_ip = Some(bound_canon);
            } else {
                // Specific LAN bind (e.g. 192.168.1.50:3758): block DNS rebinding
                // to the bound LAN IP (or IPv6 transition embeddings of it) on this port.
                spec.blocked_ip = Some(bound_canon);
            }
        }
        let client = self.client(spec)?;
        Ok((url, client))
    }
}

/// Process-wide shared [`ClientFactory`] used by all production outbound connectors.
pub fn global_client_factory() -> &'static ClientFactory {
    static FACTORY: OnceLock<ClientFactory> = OnceLock::new();
    FACTORY.get_or_init(ClientFactory::new)
}

/// Register the proxy's bound listening socket address with the global egress factory.
pub fn register_self_listener(addr: SocketAddr) {
    global_client_factory().set_self_listener(Some(addr));
}

/// Read the registered proxy listening socket address, if any.
pub fn self_listener() -> Option<SocketAddr> {
    global_client_factory().self_listener()
}

/// Update both `mw_core::tls::set_runtime_pqc_enabled` and the global
/// [`ClientFactory`] live on startup and config reload.
pub fn reconfigure_global(post_quantum_key_exchange: bool, egress_proxy: Option<String>) {
    crate::tls::set_runtime_pqc_enabled(post_quantum_key_exchange);
    global_client_factory().reconfigure(post_quantum_key_exchange, egress_proxy);
}

// ---------------------------------------------------------------------------
// I052-Safe `reqwest::Error` Formatting (Bug 13)
// ---------------------------------------------------------------------------

/// Format a [`reqwest::Error`] without ever leaking its target URL, query
/// parameters, or endpoint host (I052).
pub fn format_reqwest_error(error: reqwest::Error) -> String {
    let endpoint = error.url().cloned();
    let error = error.without_url();
    let mut messages = vec![error.to_string()];
    let mut source = error.source();
    while let Some(cause) = source {
        let message = cause.to_string();
        if !messages.iter().any(|existing| existing == &message) {
            messages.push(message);
        }
        source = cause.source();
    }
    redact_url_and_host(&messages.join(": "), endpoint.as_ref())
}

fn redact_url_and_host(text: &str, endpoint: Option<&Url>) -> String {
    let lower = text.to_ascii_lowercase();
    let mut detail = String::with_capacity(text.len());
    let mut cursor = 0;
    while let Some(offset) = ["http://", "https://", "ws://", "wss://"]
        .iter()
        .filter_map(|scheme| lower[cursor..].find(scheme))
        .min()
    {
        let start = cursor + offset;
        let end = text[start..]
            .find(char::is_whitespace)
            .map_or(text.len(), |offset| start + offset);
        detail.push_str(&text[cursor..start]);
        detail.push_str("[redacted-endpoint]");
        cursor = end;
    }
    detail.push_str(&text[cursor..]);
    match endpoint.and_then(Url::host_str) {
        Some(host) => redact_host_token(&detail, host.trim_matches(['[', ']'])),
        None => detail,
    }
}

fn redact_host_token(text: &str, host: &str) -> String {
    if host.is_empty() {
        return text.to_owned();
    }
    let lower = text.to_ascii_lowercase();
    let needle = host.to_ascii_lowercase();
    let ipv6 = host.contains(':');
    let host_character =
        |byte: u8| byte.is_ascii_alphanumeric() || b".-_".contains(&byte) || (ipv6 && byte == b':');
    let bytes = lower.as_bytes();
    let mut redacted = String::with_capacity(text.len());
    let mut cursor = 0;
    for (start, _) in lower.match_indices(&needle) {
        let end = start + needle.len();
        let before_ok = start == 0 || !host_character(bytes[start - 1]);
        let after_ok = end == bytes.len() || !host_character(bytes[end]);
        if before_ok && after_ok && start >= cursor {
            redacted.push_str(&text[cursor..start]);
            redacted.push_str("[redacted-host]");
            cursor = end;
        }
    }
    redacted.push_str(&text[cursor..]);
    redacted
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct FlippingDns {
        answers: Vec<Vec<IpAddr>>,
        calls: AtomicUsize,
    }

    #[async_trait]
    impl DnsLookup for FlippingDns {
        async fn lookup(&self, _host: &str) -> io::Result<Vec<IpAddr>> {
            let idx = self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(self.answers[idx % self.answers.len()].clone())
        }
    }

    #[test]
    fn canonicalize_unwraps_ipv4_mapped_and_nat64() {
        let v4 = IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254));
        let mapped: IpAddr = "::ffff:169.254.169.254".parse().unwrap();
        let nat64: IpAddr = "64:ff9b::169.254.169.254".parse().unwrap();
        assert_eq!(canonicalize_ip(mapped), v4);
        assert_eq!(canonicalize_ip(nat64), v4);
        assert!(is_imds_or_link_local_ip(mapped));
        assert!(is_imds_or_link_local_ip(nat64));
        assert!(is_imds_or_link_local_ip("fd00:ec2::254".parse().unwrap()));
        assert!(is_imds_or_link_local_ip("100.100.100.200".parse().unwrap()));
    }

    #[test]
    fn judge_endpoint_allows_lan_docker_loopback_and_blocks_imds_and_public_http() {
        for ok in [
            "https://api.openai.com/v1",
            "http://127.0.0.1:11434/v1",
            "http://[::1]:11434/v1",
            "http://LOCALHOST:11434/v1",
            "http://10.0.0.5:11434/v1",
            "http://192.168.1.50:8000/v1",
            "http://172.16.0.10:8000/v1",
            "http://ollama:11434/v1",
            "http://vllm.lan:8000/v1",
            "http://judge.local:8000/v1",
        ] {
            assert!(validate_judge_endpoint(ok).is_ok(), "should allow {ok}");
        }
        for bad in [
            "http://api.openai.com/v1",
            "http://8.8.8.8:8080/v1",
            "http://169.254.169.254/latest/meta-data/",
            "https://169.254.169.254/v1",
            "https://[::ffff:169.254.169.254]/v1",
            "https://[64:ff9b::169.254.169.254]/v1",
            "https://[fd00:ec2::254]/v1",
            "https://100.100.100.200/v1",
            "https://metadata.google.internal./v1",
            "http://metadata.google.internal/v1",
            "http://0.0.0.0:11434/v1",
            "https://[::]:11434/v1",
            "ftp://127.0.0.1/v1",
        ] {
            assert!(validate_judge_endpoint(bad).is_err(), "should reject {bad}");
        }
    }

    /// Deterministic seeded property test (`< 2s`, prints failing seed + minimal counterexample):
    /// sweeps IPv4, IPv6, IPv4-mapped IPv6 (`::ffff:*`), NAT64 (`64:ff9b::/96`), CGNAT, IMDS,
    /// `0.0.0.0/8`, `[::1]`, `*.localhost`, `metadata.google.internal.`, and flipping mock DNS
    /// answers across all 3 TrustZones, asserting zero disallowed connects and identical verdicts
    /// for IPv4 vs IPv4-mapped IPv6 / NAT64 equivalents.
    #[tokio::test]
    async fn prop_ssrf_canonical_ip_and_dns_rebinding() {
        let seed: u64 = 0xA013_5552_4649_5053;
        let cases: usize = std::env::var("MW_PROP_CASES")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(256);
        let mut state = seed;
        let mut next_u64 = || -> u64 {
            state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = state;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        };

        // 1. Canonical equivalence invariant: for every generated IPv4 address, its
        //    IPv6 transition encodings (::ffff:v4, 64:ff9b::/96, 64:ff9b:1::/48,
        //    2002::/16 6to4, and ::v4 IPv4-compatible) MUST produce consistent
        //    verdicts across all classifiers and TrustZones.
        let special_v4s = [
            Ipv4Addr::new(169, 254, 169, 254),
            Ipv4Addr::new(169, 254, 170, 2),
            Ipv4Addr::new(168, 63, 129, 16), // Azure WireServer / IMDS
            Ipv4Addr::new(100, 100, 100, 200),
            Ipv4Addr::new(100, 64, 0, 1),
            Ipv4Addr::new(100, 127, 255, 254),
            Ipv4Addr::new(127, 0, 0, 1),
            Ipv4Addr::new(127, 255, 255, 254),
            Ipv4Addr::new(0, 0, 0, 0),
            Ipv4Addr::new(0, 1, 2, 3),
            Ipv4Addr::new(10, 0, 0, 1),
            Ipv4Addr::new(172, 16, 0, 1),
            Ipv4Addr::new(192, 168, 1, 1),
            Ipv4Addr::new(224, 0, 0, 1),
            Ipv4Addr::new(240, 0, 0, 1),
            Ipv4Addr::new(255, 255, 255, 255),
            Ipv4Addr::new(192, 0, 2, 1),
            Ipv4Addr::new(198, 51, 100, 1),
            Ipv4Addr::new(203, 0, 113, 1),
            Ipv4Addr::new(8, 8, 8, 8),
            Ipv4Addr::new(1, 1, 1, 1),
            Ipv4Addr::new(93, 184, 216, 34),
        ];

        for case in 0..cases {
            let v4 = if case < special_v4s.len() {
                special_v4s[case]
            } else {
                let r = next_u64();
                Ipv4Addr::new(
                    (r & 0xff) as u8,
                    ((r >> 8) & 0xff) as u8,
                    ((r >> 16) & 0xff) as u8,
                    ((r >> 24) & 0xff) as u8,
                )
            };
            let o = v4.octets();
            let hi = u16::from_be_bytes([o[0], o[1]]);
            let lo = u16::from_be_bytes([o[2], o[3]]);
            let mapped_v6 = v4.to_ipv6_mapped();
            let nat64_v6 = Ipv6Addr::new(0x0064, 0xff9b, 0, 0, 0, 0, hi, lo);
            let nat64_local_v6 = Ipv6Addr::new(0x0064, 0xff9b, 0x0001, 0, 0, 0, hi, lo);
            let six_to_four_v6 = Ipv6Addr::new(0x2002, hi, lo, 0, 0, 0, 0, 0);
            let compat_v6 = (v4 != Ipv4Addr::UNSPECIFIED && v4 != Ipv4Addr::new(0, 0, 0, 1))
                .then_some(Ipv6Addr::new(0, 0, 0, 0, 0, 0, hi, lo));

            // All transition encodings MUST agree on IP classifiers and OperatorEndpoint.
            let v4_op = check_ip_for_zone(IpAddr::V4(v4), TrustZone::OperatorEndpoint).is_ok();
            let v4_loop = is_loopback_ip(IpAddr::V4(v4));
            let v4_priv = is_loopback_or_private_ip(IpAddr::V4(v4));
            let v4_blocked = is_unconditionally_blocked_ip(IpAddr::V4(v4));
            let mut transition_v6s = vec![
                ("mapped", mapped_v6),
                ("nat64", nat64_v6),
                ("nat64_local", nat64_local_v6),
                ("6to4", six_to_four_v6),
            ];
            if let Some(compat) = compat_v6 {
                transition_v6s.push(("ipv4_compat", compat));
            }
            for (kind, v6) in transition_v6s {
                let ip = IpAddr::V6(v6);
                assert_eq!(
                    check_ip_for_zone(ip, TrustZone::OperatorEndpoint).is_ok(),
                    v4_op,
                    "seed={seed:#x} case={case} v4={v4} {kind}={v6}: OperatorEndpoint verdict diverged"
                );
                assert_eq!(
                    is_loopback_ip(ip),
                    v4_loop,
                    "seed={seed:#x} case={case} v4={v4} {kind}={v6}: is_loopback_ip diverged"
                );
                assert_eq!(
                    is_loopback_or_private_ip(ip),
                    v4_priv,
                    "seed={seed:#x} case={case} v4={v4} {kind}={v6}: is_loopback_or_private_ip diverged"
                );
                assert_eq!(
                    is_unconditionally_blocked_ip(ip),
                    v4_blocked,
                    "seed={seed:#x} case={case} v4={v4} {kind}={v6}: is_unconditionally_blocked_ip diverged"
                );
                // PublicStrict MUST unconditionally reject ALL IPv6 transition encodings
                // (including ::8.8.8.8, 64:ff9b:1::8.8.8.8, 2002:0808:0808::).
                assert!(
                    check_ip_for_zone(ip, TrustZone::PublicStrict).is_err(),
                    "seed={seed:#x} case={case} {kind}={v6}: PublicStrict must reject IPv6 transition encoding"
                );
                // LocalLoopback permits genuine ::ffff:127.0.0.0/8 only; non-native
                // transition prefixes (NAT64, 6to4, deprecated ::a.b.c.d) MUST be rejected.
                let expected_local = kind == "mapped" && v4.is_loopback();
                assert_eq!(
                    check_ip_for_zone(ip, TrustZone::LocalLoopback).is_ok(),
                    expected_local,
                    "seed={seed:#x} case={case} v4={v4} {kind}={v6}: LocalLoopback verdict mismatch"
                );
            }
            // IMDS (including Azure WireServer 168.63.129.16) / link-local / 0.0.0.0/8 /
            // multicast / reserved MUST NEVER be allowed in ANY zone.
            if v4.is_link_local()
                || o == [168, 63, 129, 16]
                || o == [100, 100, 100, 200]
                || o[0] == 0
                || v4.is_multicast()
                || o[0] >= 240
            {
                for zone in [
                    TrustZone::PublicStrict,
                    TrustZone::OperatorEndpoint,
                    TrustZone::LocalLoopback,
                ] {
                    assert!(
                        check_ip_for_zone(IpAddr::V4(v4), zone).is_err(),
                        "seed={seed:#x} case={case} v4={v4} zone={zone:?}: unconditionally blocked IP was permitted"
                    );
                }
            }
        }

        // 2. Hostname evasion sweep (trailing dots, uppercase, *.localhost, IMDS hosts).
        let self_addr: SocketAddr = "127.0.0.1:3758".parse().unwrap();
        for host in [
            "metadata.google.internal",
            "metadata.google.internal.",
            "METADATA.GOOGLE.INTERNAL...",
            "metadata.goog.",
            "instance-data.ec2.internal.",
        ] {
            for zone in [
                TrustZone::PublicStrict,
                TrustZone::OperatorEndpoint,
                TrustZone::LocalLoopback,
            ] {
                let url = format!("https://{host}/latest/meta-data/");
                assert!(
                    validate_http_url(&url, zone, Some(self_addr)).is_err(),
                    "seed={seed:#x} host={host} zone={zone:?}: IMDS hostname must be rejected"
                );
            }
        }
        for sub in ["localhost", "foo.localhost", "a.b.localhost.", "LOCALHOST."] {
            let url = format!("https://{sub}/api");
            assert!(
                validate_http_url(&url, TrustZone::PublicStrict, Some(self_addr)).is_err(),
                "seed={seed:#x} sub={sub}: PublicStrict must reject localhost variants"
            );
            let self_url = format!("http://{sub}:3758/admin");
            assert!(
                validate_http_url(&self_url, TrustZone::OperatorEndpoint, Some(self_addr)).is_err(),
                "seed={seed:#x} sub={sub}: OperatorEndpoint must reject self-listener loopback"
            );
        }

        // 3. Flipping DNS rebinding sweep: public IP on 1st lookup, IMDS/loopback/private/transition on 2nd.
        let poison_ips: &[IpAddr] = &[
            "169.254.169.254".parse().unwrap(),
            "168.63.129.16".parse().unwrap(),
            "::ffff:169.254.169.254".parse().unwrap(),
            "::ffff:168.63.129.16".parse().unwrap(),
            "64:ff9b::169.254.169.254".parse().unwrap(),
            "64:ff9b:1::168.63.129.16".parse().unwrap(),
            "2002:a83f:8110::".parse().unwrap(),
            "::168.63.129.16".parse().unwrap(),
            "::8.8.8.8".parse().unwrap(),
            "64:ff9b:1::127.0.0.1".parse().unwrap(),
            "2002:7f00:0001::".parse().unwrap(),
            "fe80::1".parse().unwrap(),
            "fd00:ec2::254".parse().unwrap(),
            "100.100.100.200".parse().unwrap(),
            "0.0.0.0".parse().unwrap(),
            "::".parse().unwrap(),
            "127.0.0.1".parse().unwrap(),
            "::1".parse().unwrap(),
            "10.0.0.1".parse().unwrap(),
            "100.64.0.1".parse().unwrap(),
        ];
        for (idx, &poison) in poison_ips.iter().enumerate() {
            let dns = Arc::new(FlippingDns {
                answers: vec![
                    vec!["93.184.216.34".parse().unwrap()],
                    vec![poison],
                    vec!["93.184.216.34".parse().unwrap(), poison],
                ],
                calls: AtomicUsize::new(0),
            });
            let resolver = PinningDnsResolver::new(TrustZone::PublicStrict, false, dns.clone());
            // 1st lookup (global) succeeds.
            assert!(
                resolver.resolve_ips("rebind.example.test").await.is_ok(),
                "seed={seed:#x} idx={idx}: global IP lookup should pass"
            );
            // 2nd lookup (flipped to poison) MUST fail closed.
            assert!(
                resolver.resolve_ips("rebind.example.test").await.is_err(),
                "seed={seed:#x} idx={idx} poison={poison}: rebinding to non-global IP must fail closed"
            );
            // 3rd lookup (dual-record global + poison) MUST fail closed.
            assert!(
                resolver.resolve_ips("rebind.example.test").await.is_err(),
                "seed={seed:#x} idx={idx} poison={poison}: dual-record smuggling must fail closed"
            );

            // In OperatorEndpoint targeting self-listener port 3758 (block_loopback = true):
            // IMDS and loopback (including 64:ff9b:1::127.0.0.1 & 2002:7f00:0001::) MUST fail closed!
            if is_unconditionally_blocked_ip(poison) || is_loopback_ip(poison) {
                let op_dns = Arc::new(FlippingDns {
                    answers: vec![vec![poison]],
                    calls: AtomicUsize::new(0),
                });
                let op_resolver =
                    PinningDnsResolver::new(TrustZone::OperatorEndpoint, true, op_dns);
                assert!(
                    op_resolver
                        .resolve_ips("rebind.example.test")
                        .await
                        .is_err(),
                    "seed={seed:#x} idx={idx} poison={poison}: OperatorEndpoint(block_loopback) must fail closed"
                );
            }
        }
    }

    #[tokio::test]
    async fn lan_self_listener_blocks_dns_rebinding_on_matching_port_and_transition_v6() {
        let lan_self: SocketAddr = "192.168.1.50:3758".parse().unwrap();
        let lan_ip: IpAddr = "192.168.1.50".parse().unwrap();

        // Static validation blocks direct LAN IP AND IPv6 transition embeddings on the bound port.
        for blocked in [
            "http://192.168.1.50:3758/v1/chat/completions",
            "http://[::ffff:192.168.1.50]:3758/v1/chat/completions",
            "http://[64:ff9b:1::192.168.1.50]:3758/v1/chat/completions",
            "http://[2002:c0a8:0132::]:3758/v1/chat/completions",
        ] {
            assert!(
                validate_http_url(blocked, TrustZone::OperatorEndpoint, Some(lan_self)).is_err(),
                "{blocked} must be refused against LAN self_listener"
            );
        }
        // Different port on the same LAN host remains allowed for OperatorEndpoint.
        assert!(
            validate_http_url(
                "http://192.168.1.50:11434/v1/chat/completions",
                TrustZone::OperatorEndpoint,
                Some(lan_self),
            )
            .is_ok()
        );

        // Connect-time DNS rebinding to LAN self_listener IP (or any IPv6 transition encoding)
        // MUST be blocked when `blocked_ip` is set (matching bound port).
        for rebind_ip in [
            "192.168.1.50".parse::<IpAddr>().unwrap(),
            "::ffff:192.168.1.50".parse().unwrap(),
            "64:ff9b::192.168.1.50".parse().unwrap(),
            "64:ff9b:1::192.168.1.50".parse().unwrap(),
            "2002:c0a8:0132::".parse().unwrap(),
        ] {
            let dns = Arc::new(FlippingDns {
                answers: vec![vec![rebind_ip]],
                calls: AtomicUsize::new(0),
            });
            let resolver = PinningDnsResolver::new(TrustZone::OperatorEndpoint, false, dns)
                .with_blocked_ip(Some(lan_ip));
            assert!(
                resolver
                    .resolve_ips("lan-rebind.example.test")
                    .await
                    .is_err(),
                "DNS rebinding to {rebind_ip} must be blocked when LAN self_listener is {lan_self}"
            );
        }

        // Neighboring LAN IP on the same port still resolves cleanly.
        let peer_dns = Arc::new(FlippingDns {
            answers: vec![vec!["192.168.1.51".parse().unwrap()]],
            calls: AtomicUsize::new(0),
        });
        let peer_resolver = PinningDnsResolver::new(TrustZone::OperatorEndpoint, false, peer_dns)
            .with_blocked_ip(Some(lan_ip));
        assert!(
            peer_resolver
                .resolve_ips("lan-peer.example.test")
                .await
                .is_ok()
        );

        // ClientFactory::client_for_url wires `blocked_ip` automatically for matching bound port
        // and blocks an actual connect when DNS resolves to LAN self_listener.
        let live_rebind_dns = Arc::new(FlippingDns {
            answers: vec![vec![lan_ip]],
            calls: AtomicUsize::new(0),
        });
        let factory = ClientFactory::with_options(
            true,
            None,
            Some(lan_self),
            true,
            Vec::new(),
            live_rebind_dns,
        );
        let (url, client) = factory
            .client_for_url(
                "http://lan-rebind.example.test:3758/v1/models",
                ClientSpec::new(TrustZone::OperatorEndpoint)
                    .with_connect_timeout(Duration::from_secs(2)),
            )
            .expect("domain passes static check before connect-time pinning");
        assert!(
            client.get(url).send().await.is_err(),
            "connect-time DNS pinning must refuse rebind to LAN self_listener"
        );
    }

    #[tokio::test]
    async fn egress_proxy_resolves_under_operator_zone_for_public_strict_and_rejects_self_listener()
    {
        let loopback_self: SocketAddr = "127.0.0.1:3758".parse().unwrap();
        let lan_self: SocketAddr = "192.168.1.50:3758".parse().unwrap();

        // 1. validate_egress_proxy_url_with_listener blocks self_listener AND IMDS/WireServer.
        for bad in [
            "http://127.0.0.1:3758",
            "http://localhost:3758",
            "http://[::1]:3758",
            "http://[64:ff9b:1::127.0.0.1]:3758",
            "http://169.254.169.254:3128",
            "http://168.63.129.16:3128",
            "http://100.100.100.200:3128",
            "http://metadata.google.internal.:3128",
            "http://user:CANARY@proxy.example.test:3128",
            "http://user@proxy.example.test:3128",
            "http://:secret@proxy.example.test:3128",
            "socks5://user:pass@proxy.example.test:1080",
        ] {
            assert!(
                validate_egress_proxy_url_with_listener(bad, Some(loopback_self)).is_err(),
                "egress_proxy validator must reject {bad}"
            );
        }
        assert!(
            validate_egress_proxy_url_with_listener("http://192.168.1.50:3758", Some(lan_self))
                .is_err()
        );
        assert!(
            validate_egress_proxy_url_with_listener("http://10.0.0.5:3128", Some(loopback_self))
                .is_ok()
        );
        assert!(
            validate_egress_proxy_url_with_listener("http://127.0.0.1:3128", Some(loopback_self))
                .is_ok()
        );

        // 2. PinningDnsResolver(PublicStrict) resolves the configured corporate proxy host under
        //    OperatorEndpoint + self_listener while keeping direct target hosts PublicStrict.
        let dns = Arc::new(FlippingDns {
            answers: vec![
                vec!["10.0.0.5".parse().unwrap()], // proxy.corp.lan -> RFC1918 (allowed)
                vec!["10.0.0.5".parse().unwrap()], // attacker.test -> RFC1918 (PublicStrict blocks)
                vec!["168.63.129.16".parse().unwrap()], // proxy.corp.lan -> Azure IMDS (blocked)
                vec!["127.0.0.1".parse().unwrap()], // self-port proxy -> self_listener (blocked)
            ],
            calls: AtomicUsize::new(0),
        });
        let resolver = PinningDnsResolver::new(TrustZone::PublicStrict, false, dns.clone())
            .with_egress_proxy(
                Some(("proxy.corp.lan".to_string(), Some(3128))),
                Some(loopback_self),
            );
        assert!(
            resolver.resolve_ips("proxy.corp.lan").await.is_ok(),
            "corporate RFC1918 proxy host must resolve under OperatorEndpoint even for PublicStrict clients"
        );
        assert!(
            resolver.resolve_ips("attacker.example.test").await.is_err(),
            "non-proxy target host must stay strictly PublicStrict"
        );
        assert!(
            resolver.resolve_ips("proxy.corp.lan").await.is_err(),
            "configured proxy host must still block IMDS/Azure WireServer"
        );
        let self_port_resolver = PinningDnsResolver::new(TrustZone::PublicStrict, false, dns)
            .with_egress_proxy(
                Some(("self-proxy.corp.lan".to_string(), Some(3758))),
                Some(loopback_self),
            );
        assert!(
            self_port_resolver
                .resolve_ips("self-proxy.corp.lan")
                .await
                .is_err(),
            "configured proxy host on self_listener port must refuse loopback rebind"
        );

        // 3. End-to-end: a PublicStrict client configured with a loopback corporate proxy reaches
        //    the proxy without failing closed against its own proxy, while STILL rejecting
        //    private/IMDS target URLs statically.
        let proxy_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy_listener.local_addr().unwrap();
        let proxy_hits = Arc::new(AtomicUsize::new(0));
        let hits_srv = proxy_hits.clone();
        let proxy_task = tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            if let Ok((mut sock, _)) = proxy_listener.accept().await {
                hits_srv.fetch_add(1, Ordering::SeqCst);
                let mut buf = [0u8; 512];
                let _ = sock.read(&mut buf).await;
                let _ = sock
                    .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .await;
            }
        });
        let factory = ClientFactory::with_options(
            true,
            Some(format!("http://127.0.0.1:{}", proxy_addr.port())),
            Some(loopback_self),
            true,
            Vec::new(),
            Arc::new(SystemDnsLookup),
        );
        // Target SSRF check STILL rejects private/IMDS targets even when egress_proxy is set.
        assert!(
            factory
                .client_for_url(
                    "https://10.0.0.1/secret",
                    ClientSpec::new(TrustZone::PublicStrict)
                )
                .is_err()
        );
        assert!(
            factory
                .client_for_url(
                    "https://168.63.129.16/metadata",
                    ClientSpec::new(TrustZone::PublicStrict)
                )
                .is_err()
        );
        let (target_url, client) = factory
            .client_for_url(
                "https://portal.example.test/api/v1/releases/latest",
                ClientSpec::new(TrustZone::PublicStrict)
                    .with_connect_timeout(Duration::from_secs(2))
                    .with_total_timeout(Duration::from_secs(2)),
            )
            .expect("public target URL with loopback corporate proxy must build");
        // The request attempts CONNECT to our local proxy (which returns 502), proving the
        // resolver allowed the loopback corporate proxy rather than failing closed at DNS!
        let _ = client.get(target_url).send().await;
        let _ = tokio::time::timeout(Duration::from_secs(2), proxy_task).await;
        assert_eq!(
            proxy_hits.load(Ordering::SeqCst),
            1,
            "PublicStrict client must reach its configured loopback egress_proxy"
        );
    }

    #[test]
    fn rfc8215_nonzero_middle_segments_never_decode_low32_decoy_and_reject_socks5h() {
        for blocked in [
            "64:ff9b:1:a9fe:a9fe::",
            "64:ff9b:1:a9fe:a9fe::808:808",
            "64:ff9b:1:cafe::169.254.169.254",
            "64:ff9b:1:0:1::8.8.8.8",
        ] {
            let ip: IpAddr = blocked.parse().unwrap();
            assert_eq!(
                canonicalize_ip(ip),
                ip,
                "{blocked} must not extract spoofed low-32 decoy"
            );
            assert!(
                is_unconditionally_blocked_ip(ip),
                "{blocked} must be unconditionally blocked"
            );
            assert!(is_non_global_ip(ip), "{blocked} must be non-global");
            for zone in [
                TrustZone::PublicStrict,
                TrustZone::OperatorEndpoint,
                TrustZone::LocalLoopback,
            ] {
                assert!(
                    check_ip_for_zone(ip, zone).is_err(),
                    "{blocked} must be rejected in {zone:?}"
                );
            }
        }
        // RFC 6052 well-known prefix 64:ff9b::/96 remains non-global and blocks IMDS in all zones.
        assert!(is_non_global_ip("64:ff9b::8.8.8.8".parse().unwrap()));
        assert!(
            check_ip_for_zone(
                "64:ff9b::169.254.169.254".parse().unwrap(),
                TrustZone::OperatorEndpoint
            )
            .is_err()
        );
        // Remote-DNS socks5h:// is rejected; local-DNS socks5:// remains permitted.
        let loopback_self: SocketAddr = "127.0.0.1:3758".parse().unwrap();
        assert!(
            validate_egress_proxy_url_with_listener(
                "socks5h://proxy.example.test:1080",
                Some(loopback_self),
            )
            .is_err()
        );
        assert!(
            validate_egress_proxy_url_with_listener(
                "socks5://proxy.example.test:1080",
                Some(loopback_self),
            )
            .is_ok()
        );
    }
}
