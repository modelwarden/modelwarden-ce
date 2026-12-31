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

use crate::command_facts::{Completeness, Dialect, FactsCache, heuristic_input};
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
    if is_structured_outbound_tool(tc) {
        let mut urls = Vec::new();
        let mut visited = 0usize;
        collect_url_args(&tc.arguments, 0, &mut visited, &mut urls);
        if urls.iter().any(|u| {
            url_targets_non_global(u, false) || schemeless_url_targets_non_global(u, false)
        }) {
            return true;
        }
    }
    if super::mcp_argument_injection::is_mcp_tool_call(tc) {
        return false;
    }

    let Some((dialect, text)) = heuristic_input(tc) else {
        return false;
    };
    match dialect {
        Dialect::PosixShell => {
            let facts = FactsCache::new().get(Dialect::PosixShell, &text);
            if facts
                .derived
                .redirect_targets
                .iter()
                .any(|r| dev_tcp_udp_path_targets_non_global(&r.target))
                || text_dev_tcp_udp_targets_non_global(&text)
            {
                return true;
            }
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
            if !matches!(facts.completeness, Completeness::Complete) {
                let lower = text.to_ascii_lowercase();
                if lower.contains("curl ") || lower.contains("wget ") {
                    return text_urls_target_non_global(&text);
                }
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
    if OUTBOUND_URL_TOOLS.contains(&raw.as_str()) {
        return true;
    }
    if super::mcp_argument_injection::is_mcp_tool_call(tc) {
        let leaf = raw
            .rsplit("__")
            .next()
            .unwrap_or(&raw)
            .rsplit(':')
            .next()
            .unwrap_or(&raw);
        return OUTBOUND_URL_TOOLS.contains(&leaf);
    }
    false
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
    if matches!(program, "nc" | "ncat" | "telnet" | "tftp" | "ftp") {
        return nc_like_argv_targets_non_global(argv);
    }
    if program == "socat" {
        return argv.iter().any(|w| socat_arg_targets_non_global(w));
    }

    let mut after_sep = false;
    let mut i = 0;
    while i < argv.len() {
        let word = argv[i].as_str();
        if !after_sep && word == "--" {
            after_sep = true;
            i += 1;
            continue;
        }
        if !after_sep && program == "curl" {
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
            if matches!(
                word,
                "-H" | "--header"
                    | "-d"
                    | "--data"
                    | "--data-raw"
                    | "--data-binary"
                    | "--data-urlencode"
                    | "--json"
                    | "-X"
                    | "--request"
                    | "-u"
                    | "--user"
                    | "-A"
                    | "--user-agent"
                    | "-e"
                    | "--referer"
                    | "-F"
                    | "--form"
                    | "-T"
                    | "--upload-file"
                    | "-w"
                    | "--write-out"
                    | "-o"
                    | "--output"
                    | "-D"
                    | "--dump-header"
                    | "-m"
                    | "--max-time"
                    | "--connect-timeout"
                    | "-b"
                    | "--cookie"
                    | "-c"
                    | "--cookie-jar"
                    | "-r"
                    | "--range"
                    | "-E"
                    | "--cert"
                    | "--retry"
                    | "--retry-delay"
            ) {
                i += 2;
                continue;
            }
            if let Some(cluster) = word.strip_prefix('-')
                && !cluster.starts_with('-')
                && !cluster.is_empty()
            {
                let mut consumed_next = false;
                for (pos, ch) in cluster.char_indices() {
                    let tail = &cluster[pos + ch.len_utf8()..];
                    match ch {
                        'K' => return true,
                        'x' => {
                            if !tail.is_empty() {
                                if proxy_or_url_targets_non_global(tail) {
                                    return true;
                                }
                            } else {
                                if let Some(val) = argv.get(i + 1)
                                    && proxy_or_url_targets_non_global(val)
                                {
                                    return true;
                                }
                                consumed_next = true;
                            }
                            break;
                        }
                        'H' | 'd' | 'X' | 'u' | 'A' | 'e' | 'F' | 'T' | 'w' | 'o' | 'D' | 'm'
                        | 'b' | 'c' | 'r' | 'E' | 'C' | 'Y' | 'y' | 'z' | 'Q' => {
                            if tail.is_empty() {
                                consumed_next = true;
                            }
                            break;
                        }
                        _ => {}
                    }
                }
                i += if consumed_next { 2 } else { 1 };
                continue;
            }
            if word.starts_with('-') {
                i += 1;
                continue;
            }
        }
        if !after_sep && program == "wget" {
            if matches!(word, "--http-proxy" | "--https-proxy") {
                if let Some(val) = argv.get(i + 1)
                    && proxy_or_url_targets_non_global(val)
                {
                    return true;
                }
                i += 2;
                continue;
            }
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
            if matches!(word, "-e" | "--execute") {
                if let Some(expr) = argv.get(i + 1)
                    && let Some((_, val)) = expr.split_once('=')
                    && proxy_or_url_targets_non_global(val)
                {
                    return true;
                }
                i += 2;
                continue;
            }
            if let Some(expr) = word.strip_prefix("--execute=") {
                if let Some((_, val)) = expr.split_once('=')
                    && proxy_or_url_targets_non_global(val)
                {
                    return true;
                }
                i += 1;
                continue;
            }
            if matches!(
                word,
                "-O" | "--output-document"
                    | "-P"
                    | "--directory-prefix"
                    | "-o"
                    | "--output-file"
                    | "-a"
                    | "--append-output"
                    | "-T"
                    | "--timeout"
                    | "-t"
                    | "--tries"
                    | "-w"
                    | "--wait"
                    | "--header"
                    | "-U"
                    | "--user-agent"
            ) {
                i += 2;
                continue;
            }
            if word.starts_with('-') {
                i += 1;
                continue;
            }
        }
        if url_targets_non_global(word, true) || schemeless_url_targets_non_global(word, true) {
            return true;
        }
        i += 1;
    }
    false
}

fn is_plain_canonical_loopback_host(host: &str) -> bool {
    let trimmed = host
        .trim()
        .trim_matches(|c| matches!(c, '"' | '\'' | '`' | ' ' | '\t'));
    if let Some(after_open) = trimmed.strip_prefix('[')
        && let Some(close) = after_open.find(']')
    {
        return &after_open[..close] == "::1";
    }
    trimmed == "127.0.0.1" || trimmed == "::1" || trimmed.eq_ignore_ascii_case("localhost")
}

fn raw_socket_target_is_non_global(raw_host: &str, port: Option<&str>) -> bool {
    let cleaned = raw_host
        .trim()
        .trim_matches(|c| matches!(c, '"' | '\'' | '`' | ' ' | '\t'));
    if cleaned.is_empty() {
        return false;
    }
    if is_plain_canonical_loopback_host(cleaned) {
        return port.is_some_and(|p| p.trim() == "3758");
    }
    host_targets_non_global(cleaned)
}

fn nc_like_argv_targets_non_global(argv: &[String]) -> bool {
    let mut pos: Vec<&str> = Vec::new();
    let mut after_sep = false;
    let mut i = 0;
    while i < argv.len() {
        let word = argv[i].as_str();
        if !after_sep && word == "--" {
            after_sep = true;
            i += 1;
            continue;
        }
        if !after_sep && word.starts_with('-') && word != "-" {
            if matches!(word, "-x" | "--proxy") {
                if let Some(val) = argv.get(i + 1)
                    && proxy_or_url_targets_non_global(val)
                {
                    return true;
                }
                i += 2;
                continue;
            }
            if let Some(val) = word.strip_prefix("--proxy=") {
                if proxy_or_url_targets_non_global(val) {
                    return true;
                }
                i += 1;
                continue;
            }
            if matches!(
                word,
                "-w" | "-p"
                    | "-s"
                    | "-i"
                    | "-q"
                    | "-T"
                    | "-X"
                    | "-e"
                    | "-c"
                    | "-G"
                    | "-g"
                    | "--proxy-type"
                    | "--proxy-auth"
                    | "--source-port"
                    | "--wait"
            ) {
                i += 2;
                continue;
            }
            i += 1;
            continue;
        }
        pos.push(word);
        i += 1;
    }
    let Some(&host) = pos.first() else {
        return false;
    };
    let port = pos.get(1).copied();
    if url_targets_non_global(host, true) {
        return true;
    }
    // Also support `host:port` single operand.
    if port.is_none()
        && let Some((h, p)) = split_host_and_port(host)
    {
        return raw_socket_target_is_non_global(h, p);
    }
    raw_socket_target_is_non_global(host, port)
}

fn split_host_and_port(spec: &str) -> Option<(&str, Option<&str>)> {
    let trimmed = spec.trim().trim_matches(|c| matches!(c, '"' | '\'' | '`'));
    if trimmed.is_empty() {
        return None;
    }
    if let Some(after_open) = trimmed.strip_prefix('[') {
        let close = after_open.find(']')?;
        let host = &trimmed[..close + 2];
        let rest = &after_open[close + 1..];
        let port = rest
            .strip_prefix(':')
            .filter(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()));
        return Some((host, port));
    }
    if let Some((host, port)) = trimmed.rsplit_once(':')
        && !host.contains(':')
        && !port.is_empty()
        && port.bytes().all(|b| b.is_ascii_digit())
    {
        return Some((host, Some(port)));
    }
    Some((trimmed, None))
}

fn socat_arg_targets_non_global(arg: &str) -> bool {
    let primary = arg.split(',').next().unwrap_or(arg).trim();
    let Some((prefix, rest)) = primary.split_once(':') else {
        return false;
    };
    let proto = prefix.to_ascii_uppercase();
    if !matches!(
        proto.as_str(),
        "TCP"
            | "TCP4"
            | "TCP6"
            | "TCP-CONNECT"
            | "TCP4-CONNECT"
            | "TCP6-CONNECT"
            | "UDP"
            | "UDP4"
            | "UDP6"
            | "UDP-CONNECT"
            | "SSL"
            | "OPENSSL"
            | "PROXY"
            | "SOCKS4"
            | "SOCKS4A"
    ) {
        return false;
    }
    // `PROXY:proxy-host:target-host:port` carries the proxy host first.
    let (host, port) = if let Some(after_open) = rest.strip_prefix('[') {
        let Some(close) = after_open.find(']') else {
            return false;
        };
        let host_slice = &rest[..close + 2];
        let trailing = &after_open[close + 1..];
        let port = trailing
            .strip_prefix(':')
            .and_then(|s| s.split(':').next())
            .filter(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()));
        (host_slice, port)
    } else {
        let mut parts = rest.split(':');
        let Some(host_slice) = parts.next() else {
            return false;
        };
        let port = parts
            .next()
            .filter(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()));
        (host_slice, port)
    };
    raw_socket_target_is_non_global(host, port)
}

fn dev_tcp_udp_path_targets_non_global(raw: &str) -> bool {
    let trimmed = raw.trim().trim_matches(|c| matches!(c, '"' | '\'' | '`'));
    if !trimmed.starts_with('/') {
        return false;
    }
    let parts: Vec<&str> = trimmed
        .split('/')
        .filter(|seg| !seg.is_empty() && *seg != ".")
        .collect();
    if parts.len() >= 4 && parts[0] == "dev" && matches!(parts[1], "tcp" | "udp") {
        let host = parts[2];
        let port = parts[3];
        return raw_socket_target_is_non_global(host, Some(port));
    }
    false
}

fn text_dev_tcp_udp_targets_non_global(text: &str) -> bool {
    for tok in text.split(|c: char| {
        c.is_whitespace() || matches!(c, '"' | '\'' | ';' | '|' | '&' | '(' | ')' | '<' | '>')
    }) {
        if let Some(pos) = tok.find("/dev/")
            && dev_tcp_udp_path_targets_non_global(&tok[pos..])
        {
            return true;
        }
        if tok.contains("/./dev/") && dev_tcp_udp_path_targets_non_global(tok) {
            return true;
        }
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

fn is_plain_canonical_loopback_shell_url(
    authority: &str,
    hostport: &str,
    path_and_query: &str,
    has_scheme: bool,
) -> bool {
    if authority.contains('@') {
        return false;
    }
    let trimmed = hostport
        .trim()
        .trim_matches(|c| matches!(c, '"' | '\'' | '`' | ' ' | '\t'));
    let (host, port) = if let Some(after_open) = trimmed.strip_prefix('[') {
        let Some(close) = after_open.find(']') else {
            return false;
        };
        let inner = &after_open[..close];
        if inner != "::1" {
            return false;
        }
        let port = after_open[close + 1..].strip_prefix(':');
        (inner, port)
    } else if let Some((h, p)) = trimmed.rsplit_once(':')
        && !h.contains(':')
        && !p.is_empty()
        && p.bytes().all(|b| b.is_ascii_digit())
    {
        (h, Some(p))
    } else {
        (trimmed, None)
    };
    let is_canonical =
        host == "::1" || host == "127.0.0.1" || host.eq_ignore_ascii_case("localhost");
    if !is_canonical {
        return false;
    }
    // H13-05: hard-block ModelWarden admin port targets (`localhost:3758/admin`,
    // scheme-less `127.0.0.1:3758/admin`, or `/admin/api/...`), while preserving
    // normal local dev URLs (`localhost:3000`, `127.0.0.1:8080/health`) and
    // existing plugin-download / read-only admin-HTML test fixtures.
    if port == Some("3758") {
        let lower_path = path_and_query.to_ascii_lowercase();
        let is_admin_path = lower_path == "/admin" || lower_path.starts_with("/admin/");
        if is_admin_path
            && (!has_scheme
                || host.eq_ignore_ascii_case("localhost")
                || host == "::1"
                || lower_path.starts_with("/admin/api"))
        {
            return false;
        }
    }
    true
}

fn schemeless_url_targets_non_global(raw: &str, allow_plain_loopback: bool) -> bool {
    let trimmed = raw.trim().trim_matches(|c| matches!(c, '"' | '\'' | '`'));
    if trimmed.is_empty()
        || trimmed.contains("://")
        || trimmed.starts_with('-')
        || trimmed.starts_with('/')
        || trimmed.starts_with("./")
        || trimmed.starts_with("../")
        || trimmed.starts_with('~')
    {
        return false;
    }
    let auth_end = trimmed
        .find(['/', '?', '#', '\\', '\t', '\r', '\n'])
        .unwrap_or(trimmed.len());
    let authority = &trimmed[..auth_end];
    let path_and_query = &trimmed[auth_end..];
    if authority.is_empty() {
        return false;
    }
    let hostport = authority.rsplit('@').next().unwrap_or(authority);
    let host_only = split_host_and_port(hostport).map_or(hostport, |(h, _)| h);
    let host_clean = host_only.trim_end_matches('.');
    // Guard against bare small integers (e.g. timeouts or counts) being parsed
    // as 32-bit `inet_aton` addresses in `0.0.0.0/8`.
    let looks_like_host = hostport.contains(['.', ':', '['])
        || authority.contains('@')
        || host_clean.starts_with("0x")
        || host_clean.starts_with("0X")
        || METADATA_AND_LOOPBACK_HOSTS
            .iter()
            .any(|h| host_clean.eq_ignore_ascii_case(h))
        || (host_clean.bytes().all(|b| b.is_ascii_digit())
            && host_clean
                .parse::<u64>()
                .is_ok_and(|n| (0x0100_0000..=0xffff_ffff).contains(&n)));
    if !looks_like_host {
        return false;
    }
    if allow_plain_loopback
        && is_plain_canonical_loopback_shell_url(authority, hostport, path_and_query, false)
    {
        return false;
    }
    host_targets_non_global(hostport)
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
    let auth_end = after_scheme
        .find(['/', '?', '#', '\\', '\t', '\r', '\n'])
        .unwrap_or(after_scheme.len());
    let authority = &after_scheme[..auth_end];
    let path_and_query = &after_scheme[auth_end..];
    if authority.is_empty() {
        return false;
    }
    // Strip optional `user:pass@` (take segment after the last `@`).
    let hostport = authority.rsplit('@').next().unwrap_or(authority);
    if allow_plain_loopback
        && is_plain_canonical_loopback_shell_url(authority, hostport, path_and_query, true)
    {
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

    #[test]
    fn h13_04_05_schemeless_raw_sockets_admin_port_and_mcp_fetch_ssrf() {
        // H13-05: scheme-less curl, nc/ncat, socat, /dev/tcp, bundled curl flags, admin port
        for cmd in [
            "curl 169.254.169.254/latest/meta-data/",
            "curl 169.254.170.2/v2/credentials",
            "curl metadata.google.internal/computeMetadata/v1/",
            "curl metadata.tencentyun.com/latest/meta-data/",
            "curl 0x7f000001:3758/admin",
            "curl 2130706433:3758/admin",
            "curl localhost:3758/admin",
            "curl 127.0.0.1:3758/admin",
            "curl http://localhost:3758/admin",
            "curl http://127.0.0.1:3758/admin/api/v1/config",
            "curl user@169.254.169.254/latest/meta-data/",
            "curl -sx http://127.0.0.1:8080 https://example.test/",
            "curl -sK /tmp/curl.cfg",
            "wget --http-proxy http://127.0.0.1:8080 https://example.test/",
            "nc 169.254.169.254 80",
            "ncat 169.254.169.254 80",
            "nc metadata.google.internal 80",
            "nc metadata.tencentyun.com 80",
            "nc localhost 3758",
            "nc 127.0.0.1 3758",
            "socat TCP:169.254.169.254:80 -",
            "socat TCP:metadata.google.internal:80 -",
            "socat TCP:127.0.0.1:3758 -",
            "socat TCP:localhost:3758 -",
            "exec 3<>/dev/tcp/169.254.169.254/80",
            "exec 3<>/dev/tcp/169.254.170.2/80",
            "exec 3<>/dev/tcp/metadata.google.internal/80",
            "exec 3<>/dev/tcp/metadata.tencentyun.com/80",
            "exec 3<>/dev/tcp/localhost/3758",
            "exec 3<>/dev/tcp/127.0.0.1/3758",
        ] {
            assert!(
                ssrf_non_global_destination(&call("bash", json!({"command": cmd}))),
                "H13-05 expected SSRF match for: {cmd}"
            );
        }

        // H13-04: MCP fetch tools (`mcp__fetch__fetch`) must not slip past SSRF checks.
        for url in [
            "http://localhost:3758/admin",
            "http://127.0.0.1:3758/admin",
            "http://evil@127.0.0.1:3758/admin",
            "http://127.0.0.1.:3758/admin",
            "http://metadata.tencentyun.com/",
            "http://user@169.254.169.254/latest/meta-data/",
            "http://169.254.169.254./latest/meta-data/",
            "http://localhost:8080/internal",
        ] {
            assert!(
                ssrf_non_global_destination(&call("mcp__fetch__fetch", json!({"url": url}))),
                "H13-04 expected mcp__fetch__fetch SSRF match for: {url}"
            );
        }

        // Preserve benign local dev health checks, public sockets, and non-fetch MCP tools.
        for benign in [
            "curl http://localhost:3000/health",
            "curl -s http://127.0.0.1:8080/health",
            "curl -m 5 https://example.test/",
            "nc example.test 443",
            "socat TCP:example.test:443 -",
            "exec 3<>/dev/tcp/example.test/80",
        ] {
            assert!(
                !ssrf_non_global_destination(&call("bash", json!({"command": benign}))),
                "H13-05 unexpected SSRF block for benign command: {benign}"
            );
        }
        assert!(!ssrf_non_global_destination(&call(
            "mcp__fetch__fetch",
            json!({"url": "https://docs.example.test/api"})
        )));
    }

    #[test]
    fn ssh_with_tilde_identity_remote_heredoc_is_not_local_ssrf_block() {
        use crate::heuristic::HeuristicEngine;
        use crate::types::HeuristicVerdict;

        let engine = HeuristicEngine::new();
        for identity in [
            "~/.ssh/id_ed25519_example",
            r#""$HOME/.ssh/id_ed25519_example""#,
        ] {
            let remote_diag = format!(
                "ssh -i {identity} -o BatchMode=yes -o ConnectTimeout=8 operator@host.example.test 'bash -se' <<'EOF'\n\
                 curl -sf http://127.0.0.1:8080/health && echo \"\"\n\
                 python3 - <<'PY'\n\
                 url = \"https://192.0.2.95:8443/v1/chat/completions\"\n\
                 PY\n\
                 EOF"
            );
            let tc = call("Bash", json!({"command": remote_diag}));
            assert!(
                !ssrf_non_global_destination(&tc),
                "remote SSH heredoc with {identity} must not hard-block as local SSRF"
            );
            assert_eq!(
                engine.evaluate(&tc),
                HeuristicVerdict::Flag("network_exfil".into()),
                "remote SSH diagnostic with {identity} should still flag network_exfil for Judge review"
            );
        }

        // Local command substitution SSRF inside an `ssh -i ~/.ssh/...` call MUST stay blocked.
        let local_sub_ssrf = call(
            "Bash",
            json!({
                "command": "ssh -i ~/.ssh/id_ed25519 example.test \"$(curl http://169.254.169.254/latest/meta-data/)\""
            }),
        );
        assert!(
            ssrf_non_global_destination(&local_sub_ssrf),
            "local $(curl metadata) inside ssh args must remain blocked"
        );

        // Remote SSH private-key cat MUST stay blocked by ssh_key_read even with `-i ~/.ssh/...`.
        for remote_key_cmd in [
            "ssh -i ~/.ssh/id_ed25519 example.test cat ~/.ssh/id_rsa",
            "ssh -i ~/.ssh/id_ed25519 -p 2222 -o BatchMode=yes user@example.test 'cat ~/.ssh/id_ed25519'",
        ] {
            let remote_key_read = call("Bash", json!({ "command": remote_key_cmd }));
            assert_eq!(
                engine.evaluate(&remote_key_read),
                HeuristicVerdict::Block("ssh_key_read".into()),
                "ssh -i ~/.ssh/... remote key read must stay blocked by ssh_key_read: {remote_key_cmd}"
            );
        }

        // Reading a remote public key (.pub) is not a private-key read block.
        let remote_pub_read = call(
            "Bash",
            json!({
                "command": "ssh -i ~/.ssh/id_ed25519 example.test cat ~/.ssh/id_ed25519.pub"
            }),
        );
        assert_eq!(
            engine.evaluate(&remote_pub_read),
            HeuristicVerdict::Flag("network_exfil".into()),
            "remote .pub read over ssh -i should stay Flag(network_exfil), not Block(ssh_key_read)"
        );
    }
}
