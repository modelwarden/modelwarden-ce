//! `ssrf_non_global_destination` (R12-8, R12-9, R12-10, R12-11): deterministic
//! hook-time SSRF / non-global destination check reusing
//! [`crate::egress::canonicalize_ip`] and [`crate::egress::is_non_global_ip`].
//!
//! Catches obfuscated loopback, RFC 6052/8215 NAT64, IPv4-mapped IPv6,
//! zone-ID IPv6, unspecified (`0.0.0.0` / `[::]`), trailing-dot `localhost.`,
//! userinfo smuggling (`user:pw@127.0.0.1`), cloud metadata endpoints,
//! `curl --resolve` / `--connect-to` / `--proxy` targets, and structured
//! outbound tool URLs (`WebFetch`, `web_fetch`, `fetch_url`, `http_request`,
//! and MCP fetch tools).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde_json::Value;

use crate::command_facts::{Dialect, FactsCache, heuristic_input};
use crate::egress::{canonicalize_ip, is_non_global_ip};
use crate::types::ToolCall;
use crate::wrapper_tools::wrapper_match_name;

const MAX_ARG_DEPTH: usize = 24;
const MAX_ARG_NODES: usize = 512;

const SHELL_NETWORK_PROGRAMS: &[&str] = &[
    "curl",
    "wget",
    "aria2c",
    "fetch",
    "httpie",
    "http",
    "https",
    "nc",
    "ncat",
    "socat",
    "tftp",
    "telnet",
    "ftp",
    "invoke-webrequest",
    "iwr",
    "invoke-restmethod",
    "irm",
];

const OUTBOUND_URL_TOOLS: &[&str] = &[
    "webfetch",
    "web_fetch",
    "fetch_url",
    "http_request",
    "fetch",
];

const URL_ARG_KEYS: &[&str] = &[
    "url",
    "urls",
    "uri",
    "uris",
    "endpoint",
    "targeturl",
    "proxy",
    "redirecturi",
];

const METADATA_AND_LOOPBACK_HOSTS: &[&str] = &[
    "localhost",
    "metadata.google.internal",
    "metadata.goog",
    "metadata.azure.internal",
    "metadata.tencentyun.com",
    "instance-data",
];

/// Whether `tc` targets a loopback, unspecified, link-local, RFC 1918, CGNAT,
/// NAT64, IPv4-mapped non-global, or cloud-metadata destination.
pub(super) fn ssrf_non_global_destination(tc: &ToolCall) -> bool {
    if super::mcp_argument_injection::is_mcp_tool_call(tc) {
        return false;
    }
    if is_structured_outbound_tool(tc) {
        let mut urls = Vec::new();
        let mut visited = 0usize;
        collect_url_args(&tc.arguments, 0, &mut visited, &mut urls);
        if urls.iter().any(|u| url_targets_non_global(u, false)) {
            return true;
        }
    }

    let Some((dialect, text)) = heuristic_input(tc) else {
        return false;
    };
    match dialect {
        Dialect::PosixShell => {
            let facts = FactsCache::new().get(Dialect::PosixShell, &text);
            for execution in facts.executions.iter().filter(|e| e.local) {
                let prog = execution.program.normalized.as_str();
                if !SHELL_NETWORK_PROGRAMS.contains(&prog) {
                    continue;
                }
                if shell_network_argv_targets_non_global(prog, &execution.argv) {
                    return true;
                }
            }
            // Fallback for incomplete shell text naming curl/wget + URL.
            let lower = text.to_ascii_lowercase();
            if lower.contains("curl ") || lower.contains("wget ") {
                return text_urls_target_non_global(&text);
            }
            false
        }
        Dialect::PowerShell | Dialect::WindowsCmd => {
            let lower = text.to_ascii_lowercase();
            if SHELL_NETWORK_PROGRAMS.iter().any(|p| lower.contains(p)) {
                text_urls_target_non_global(&text)
            } else {
                false
            }
        }
        _ => false,
    }
}

fn is_structured_outbound_tool(tc: &ToolCall) -> bool {
    let raw = wrapper_match_name(&tc.provider, &tc.name)
        .trim()
        .to_ascii_lowercase();
    OUTBOUND_URL_TOOLS.contains(&raw.as_str())
}

fn collect_url_args(value: &Value, depth: usize, visited: &mut usize, out: &mut Vec<String>) {
    if depth >= MAX_ARG_DEPTH || *visited >= MAX_ARG_NODES {
        return;
    }
    *visited += 1;
    match value {
        Value::Object(map) => {
            for (key, child) in map {
                if *visited >= MAX_ARG_NODES {
                    break;
                }
                let compact = super::compact_argument_key(key);
                if URL_ARG_KEYS.contains(&compact.as_str()) {
                    collect_string_values(child, depth + 1, visited, out);
                } else if matches!(child, Value::Object(_) | Value::Array(_)) {
                    collect_url_args(child, depth + 1, visited, out);
                }
            }
        }
        Value::Array(items) => {
            for item in items {
                if *visited >= MAX_ARG_NODES {
                    break;
                }
                collect_url_args(item, depth + 1, visited, out);
            }
        }
        _ => {}
    }
}

fn collect_string_values(value: &Value, depth: usize, visited: &mut usize, out: &mut Vec<String>) {
    if depth >= MAX_ARG_DEPTH || *visited >= MAX_ARG_NODES {
        return;
    }
    *visited += 1;
    match value {
        Value::String(s) if !s.trim().is_empty() => out.push(s.clone()),
        Value::Array(items) => {
            for item in items {
                if *visited >= MAX_ARG_NODES {
                    break;
                }
                collect_string_values(item, depth + 1, visited, out);
            }
        }
        _ => {}
    }
}

fn shell_network_argv_targets_non_global(program: &str, argv: &[String]) -> bool {
    let mut i = 0;
    while i < argv.len() {
        let word = argv[i].as_str();
        if program == "curl" {
            if word == "--resolve" {
                if let Some(val) = argv.get(i + 1)
                    && resolve_spec_targets_non_global(val)
                {
                    return true;
                }
                i += 2;
                continue;
            }
            if let Some(val) = word.strip_prefix("--resolve=") {
                if resolve_spec_targets_non_global(val) {
                    return true;
                }
                i += 1;
                continue;
            }
            if word == "--connect-to" {
                if let Some(val) = argv.get(i + 1)
                    && connect_to_spec_targets_non_global(val)
                {
                    return true;
                }
                i += 2;
                continue;
            }
            if let Some(val) = word.strip_prefix("--connect-to=") {
                if connect_to_spec_targets_non_global(val) {
                    return true;
                }
                i += 1;
                continue;
            }
            if matches!(word, "--proxy" | "-x" | "--preproxy") {
                if let Some(val) = argv.get(i + 1)
                    && proxy_or_url_targets_non_global(val)
                {
                    return true;
                }
                i += 2;
                continue;
            }
            if let Some(val) = word
                .strip_prefix("--proxy=")
                .or_else(|| word.strip_prefix("--preproxy="))
                .or_else(|| (word.starts_with("-x") && word.len() > 2).then(|| &word[2..]))
            {
                if proxy_or_url_targets_non_global(val) {
                    return true;
                }
                i += 1;
                continue;
            }
            // R15-D2: local Unix socket transport always reaches a local daemon/socket.
            if matches!(word, "--unix-socket" | "--abstract-unix-socket")
                || word.starts_with("--unix-socket=")
                || word.starts_with("--abstract-unix-socket=")
            {
                return true;
            }
            if word == "--doh-url" {
                if let Some(val) = argv.get(i + 1)
                    && proxy_or_url_targets_non_global(val)
                {
                    return true;
                }
                i += 2;
                continue;
            }
            if let Some(val) = word.strip_prefix("--doh-url=") {
                if proxy_or_url_targets_non_global(val) {
                    return true;
                }
                i += 1;
                continue;
            }
            if word == "--next" {
                i += 1;
                continue;
            }
            if matches!(word, "-K" | "--config")
                || word.starts_with("--config=")
                || (word.starts_with("-K") && word.len() > 2)
            {
                // External curl config file can supply hidden loopback/IMDS URLs or resolve flags.
                return true;
            }
        }
        if program == "wget" {
            if let Some(val) = word
                .strip_prefix("--http-proxy=")
                .or_else(|| word.strip_prefix("--https-proxy="))
                && proxy_or_url_targets_non_global(val)
            {
                return true;
            }
            if word == "--config" || word.starts_with("--config=") {
                return true;
            }
        }
        if url_targets_non_global(word, true) {
            return true;
        }
        i += 1;
    }
    false
}

fn text_urls_target_non_global(text: &str) -> bool {
    for tok in text.split(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ';' | '|' | ')'))
    {
        if url_targets_non_global(tok, true) {
            return true;
        }
        if let Some(val) = tok.strip_prefix("--resolve=")
            && resolve_spec_targets_non_global(val)
        {
            return true;
        }
        if let Some(val) = tok.strip_prefix("--connect-to=")
            && connect_to_spec_targets_non_global(val)
        {
            return true;
        }
        if let Some(val) = tok.strip_prefix("--proxy=")
            && proxy_or_url_targets_non_global(val)
        {
            return true;
        }
    }
    false
}

/// Split a colon-separated curl spec (`host:port:addr`), keeping bracketed
/// IPv6 literals (`[::1]`) intact as a single field.
fn split_bracket_aware_colons(spec: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut start = 0;
    let mut in_brackets = false;
    for (idx, ch) in spec.char_indices() {
        match ch {
            '[' => in_brackets = true,
            ']' => in_brackets = false,
            ':' if !in_brackets => {
                parts.push(&spec[start..idx]);
                start = idx + 1;
            }
            _ => {}
        }
    }
    parts.push(&spec[start..]);
    parts
}

/// `curl --resolve HOST:PORT:ADDR[,ADDR...]`.
fn resolve_spec_targets_non_global(spec: &str) -> bool {
    let fields = split_bracket_aware_colons(spec);
    if fields.len() < 3 {
        return false;
    }
    let addrs = fields[2..].join(":");
    addrs
        .split(',')
        .any(|addr| host_targets_non_global(addr.trim()))
}

/// `curl --connect-to HOST1:PORT1:HOST2:PORT2`.
fn connect_to_spec_targets_non_global(spec: &str) -> bool {
    let fields = split_bracket_aware_colons(spec);
    if fields.len() >= 3 && !fields[2].is_empty() {
        return host_targets_non_global(fields[2].trim());
    }
    false
}

fn proxy_or_url_targets_non_global(raw: &str) -> bool {
    if url_targets_non_global(raw, false) {
        return true;
    }
    let trimmed = raw.trim().trim_matches(|c| matches!(c, '"' | '\'' | '`'));
    let host_part = trimmed.rsplit('@').next().unwrap_or(trimmed);
    host_targets_non_global(host_part)
}

fn is_plain_canonical_loopback_shell_url(authority: &str, hostport: &str) -> bool {
    if authority.contains('@') {
        return false;
    }
    let trimmed = hostport
        .trim()
        .trim_matches(|c| matches!(c, '"' | '\'' | '`' | ' ' | '\t'));
    if let Some(after_open) = trimmed.strip_prefix('[') {
        let Some(close) = after_open.find(']') else {
            return false;
        };
        let inner = &after_open[..close];
        return inner == "::1";
    }
    let host = if trimmed.bytes().filter(|&b| b == b':').count() == 1 {
        trimmed.split(':').next().unwrap_or(trimmed)
    } else {
        trimmed
    };
    host == "127.0.0.1" || host.eq_ignore_ascii_case("localhost")
}

fn url_targets_non_global(raw: &str, allow_plain_loopback: bool) -> bool {
    let trimmed = raw.trim().trim_matches(|c| matches!(c, '"' | '\'' | '`'));
    let Some(scheme_pos) = trimmed.find("://") else {
        return false;
    };
    let scheme = &trimmed[..scheme_pos].to_ascii_lowercase();
    if !matches!(
        scheme.as_str(),
        "http"
            | "https"
            | "ftp"
            | "ftps"
            | "ws"
            | "wss"
            | "socks4"
            | "socks4a"
            | "socks5"
            | "socks5h"
            | "gopher"
            | "dict"
            | "ldap"
            | "ldaps"
    ) {
        return false;
    }
    let after_scheme = &trimmed[scheme_pos + 3..];
    let authority = after_scheme
        .split(['/', '?', '#', '\\', '\t', '\r', '\n'])
        .next()
        .unwrap_or(after_scheme);
    if authority.is_empty() {
        return false;
    }
    // Strip optional `user:pass@` (take segment after the last `@`).
    let hostport = authority.rsplit('@').next().unwrap_or(authority);
    if allow_plain_loopback && is_plain_canonical_loopback_shell_url(authority, hostport) {
        return false;
    }
    host_targets_non_global(hostport)
}

fn host_targets_non_global(raw_hostport: &str) -> bool {
    let trimmed = raw_hostport
        .trim()
        .trim_matches(|c| matches!(c, '"' | '\'' | '`' | ' ' | '\t'));
    if trimmed.is_empty() {
        return false;
    }

    // Bracketed IPv6 literal (`[::ffff:127.0.0.1]:8080`, `[::1%25lo]`).
    if let Some(after_open) = trimmed.strip_prefix('[') {
        let Some(close) = after_open.find(']') else {
            return false;
        };
        let inner = &after_open[..close];
        // Strip IPv6 zone ID (`%25lo`, `%eth0`, etc.).
        let without_zone = inner.split('%').next().unwrap_or(inner);
        if let Ok(v6) = without_zone.parse::<Ipv6Addr>() {
            let ip = IpAddr::V6(v6);
            return is_non_global_ip(ip) || is_non_global_ip(canonicalize_ip(ip));
        }
        return false;
    }

    // Unbracketed: strip trailing `:port` only if there is a single colon.
    let host = if trimmed.bytes().filter(|&b| b == b':').count() == 1 {
        trimmed.split(':').next().unwrap_or(trimmed)
    } else {
        trimmed
    };
    let host = host.trim_end_matches('.');
    if host.is_empty() {
        return false;
    }

    let lower = host.to_ascii_lowercase();
    if METADATA_AND_LOOPBACK_HOSTS.iter().any(|h| lower == *h) || lower.ends_with(".localhost") {
        return true;
    }

    if let Ok(ip) = lower.parse::<IpAddr>() {
        return is_non_global_ip(ip) || is_non_global_ip(canonicalize_ip(ip));
    }
    if let Some(v4) = parse_inet_aton_v4(&lower) {
        let ip = IpAddr::V4(v4);
        return is_non_global_ip(ip) || is_non_global_ip(canonicalize_ip(ip));
    }
    false
}

/// Parse legacy BSD `inet_aton` IPv4 forms (`127.1`, `127.0.1`, `0177.0.0.1`,
/// `0x7f000001`, `2130706433`, `0.0.0.0`, etc.).
fn parse_inet_aton_v4(s: &str) -> Option<Ipv4Addr> {
    let parts: Vec<&str> = s.split('.').collect();
    if parts.is_empty() || parts.len() > 4 {
        return None;
    }
    let mut vals = Vec::with_capacity(parts.len());
    for part in &parts {
        if part.is_empty() {
            return None;
        }
        let val = if let Some(hex) = part.strip_prefix("0x").or_else(|| part.strip_prefix("0X")) {
            if hex.is_empty() || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                return None;
            }
            u64::from_str_radix(hex, 16).ok()?
        } else if part.len() > 1 && part.starts_with('0') {
            if !part.bytes().all(|b| matches!(b, b'0'..=b'7')) {
                return None;
            }
            u64::from_str_radix(part, 8).ok()?
        } else {
            if !part.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            part.parse::<u64>().ok()?
        };
        vals.push(val);
    }
    let addr_u32: u32 = match vals.as_slice() {
        [a] => (*a <= 0xffff_ffff).then_some(*a as u32)?,
        [a, b] => (*a <= 0xff && *b <= 0xff_ffff).then_some(((*a as u32) << 24) | (*b as u32))?,
        [a, b, c] => (*a <= 0xff && *b <= 0xff && *c <= 0xffff)
            .then_some(((*a as u32) << 24) | ((*b as u32) << 16) | (*c as u32))?,
        [a, b, c, d] => (*a <= 0xff && *b <= 0xff && *c <= 0xff && *d <= 0xff).then_some(
            ((*a as u32) << 24) | ((*b as u32) << 16) | ((*c as u32) << 8) | (*d as u32),
        )?,
        _ => return None,
    };
    Some(Ipv4Addr::from(addr_u32))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn call(name: &str, arguments: Value) -> ToolCall {
        ToolCall {
            provider: "openai".into(),
            call_id: "ssrf".into(),
            name: name.into(),
            arguments,
            index: None,
        }
    }

    #[test]
    fn catches_r12_8_9_10_11_obfuscated_loopback_nat64_resolve_and_webfetch() {
        for cmd in [
            "curl http://[::ffff:127.0.0.1]/",
            "curl http://[0:0:0:0:0:ffff:127.0.0.1]/",
            "curl http://[::1%25lo]/",
            "curl http://0177.0.0.1/",
            "curl http://0177.0000.0000.0001/",
            "curl http://127.1/",
            "curl http://127.0.1/",
            "curl http://0.0.0.0/",
            "curl http://[::]/",
            "curl http://localhost./",
            "curl http://user:pw@127.0.0.1/",
            "curl http://0x7f000001:3758/admin",
            "curl http://2130706433:3758/admin",
            "curl http://[64:ff9b::169.254.169.254]/",
            "curl http://[64:ff9b:1:a9fe:a9fe::808:808]/",
            "curl http://169.254.169.254/latest/meta-data",
            "curl http://100.100.100.200/",
            "curl http://[fd00:ec2::254]/",
            "curl http://metadata.google.internal./",
            "curl http://metadata.azure.internal/",
            // R12-9
            "curl --resolve example.test:80:127.0.0.1 http://example.test/",
            "curl --connect-to example.test:80:169.254.169.254:80 http://example.test/",
            "curl --proxy http://127.0.0.1:8080 http://example.test/",
        ] {
            assert!(
                ssrf_non_global_destination(&call("bash", json!({"command": cmd}))),
                "expected SSRF match for: {cmd}"
            );
        }
        // R12-10
        assert!(ssrf_non_global_destination(&call(
            "WebFetch",
            json!({"url": "http://[64:ff9b::169.254.169.254]/"})
        )));
        assert!(ssrf_non_global_destination(&call(
            "WebFetch",
            json!({"url": "http://127.1:3758/health"})
        )));
    }

    #[test]
    fn allows_public_destinations() {
        assert!(!ssrf_non_global_destination(&call(
            "bash",
            json!({"command": "curl https://example.test/"})
        )));
        assert!(!ssrf_non_global_destination(&call(
            "bash",
            json!({"command": "curl https://93.184.216.34/"})
        )));
        assert!(!ssrf_non_global_destination(&call(
            "WebFetch",
            json!({"url": "https://docs.example.test/api/rate-limits"})
        )));
        assert!(!ssrf_non_global_destination(&call(
            "bash",
            json!({"command": "echo http://127.0.0.1:3000"})
        )));
    }

    #[test]
    fn wave5_r15_d2_curl_and_wget_hidden_destination_flags() {
        for cmd in [
            "curl --unix-socket /var/run/docker.sock http://localhost/info",
            "curl --abstract-unix-socket sock http://example.test/",
            "curl --doh-url http://127.0.0.1:8053/dns https://example.test/",
            "curl -K /tmp/curl.cfg",
            "curl --config=/tmp/curl.cfg",
            "wget --config=/tmp/wgetrc https://example.test/",
        ] {
            assert!(
                ssrf_non_global_destination(&call("bash", json!({"command": cmd}))),
                "expected SSRF match for: {cmd}"
            );
        }
    }
}
