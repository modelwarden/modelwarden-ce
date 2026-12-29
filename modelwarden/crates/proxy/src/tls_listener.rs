//! Non-blocking, timeout-bounded, concurrency-bounded, live-reloadable TLS
//! listener for `mw-proxy` (Antinomy #013 Bugs 4 & 9).
//!
//! Spawns each incoming TCP connection's TLS handshake in its own task bounded
//! by [`TLS_HANDSHAKE_TIMEOUT`] and a [`tokio::sync::Semaphore`] permit so a
//! single stalled TCP socket (or slow-loris burst) can NEVER freeze `/v1/*` or
//! `/admin/*` accepts. Supports live `ServerConfig` replacement via
//! [`DynamicTlsAcceptor`] so toggling `proxy.tls.post_quantum_key_exchange`
//! takes effect immediately on the very next TLS handshake without restarting.

use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use mw_core::config::ProxyTlsConfig;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, mpsc};
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::rustls::ServerConfig;
use tokio_rustls::rustls::pki_types::pem::PemObject;
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio_rustls::server::TlsStream;

use crate::response::PeerConnectAddr;

/// Maximum time allowed for a single inbound TLS handshake.
pub const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Maximum number of concurrent in-flight inbound TLS handshakes.
pub const MAX_CONCURRENT_TLS_HANDSHAKES: usize = 256;

/// Bounded read/write timeout when answering an accidental plaintext HTTP
/// request sent to a TLS-enabled listener port.
const PLAINTEXT_REDIRECT_IO_TIMEOUT: Duration = Duration::from_secs(2);

/// Maximum plaintext HTTP request head inspected for a `Host:` redirect header.
const MAX_PLAINTEXT_HTTP_HEAD_BYTES: usize = 4096;

/// Maximum accepted request target path+query length for an HTTP -> HTTPS redirect.
const MAX_REDIRECT_TARGET_BYTES: usize = 1024;

/// True when the first byte of an inbound TCP stream matches the leading ASCII
/// byte of an HTTP/1.x request method (`GET`, `HEAD`, `POST`, `PUT`, `DELETE`,
/// `OPTIONS`, `PATCH`, `CONNECT`, `TRACE`). Disjoint from all TLS record
/// content types (`0x14..=0x18`) and legacy SSLv2 (`>= 0x80`).
fn is_ascii_http_method_lead(byte: u8) -> bool {
    matches!(byte, b'G' | b'H' | b'P' | b'D' | b'O' | b'C' | b'T')
}

fn format_socket_authority(addr: SocketAddr) -> String {
    match addr.ip() {
        IpAddr::V4(ip) => format!("{ip}:{}", addr.port()),
        IpAddr::V6(ip) => format!("[{ip}]:{}", addr.port()),
    }
}

/// Validate a request target (`path[?query]`) for a single-port HTTP -> HTTPS
/// redirect, preventing protocol-relative (`//evil.test`), backslash (`/\`),
/// control-character, or CRLF header-injection open redirects.
pub(crate) fn sanitize_redirect_target(raw_target: &str) -> String {
    if raw_target.is_empty()
        || raw_target.len() > MAX_REDIRECT_TARGET_BYTES
        || !raw_target.starts_with('/')
        || raw_target.starts_with("//")
        || raw_target.starts_with("/\\")
        || raw_target
            .bytes()
            .any(|b| !(0x21..=0x7E).contains(&b) || b == b'\\')
    {
        return "/".to_string();
    }
    raw_target.to_string()
}

/// Validate a `Host` header authority for an HTTP -> HTTPS redirect, falling
/// back to the connected socket's `local_addr` when absent or malformed.
pub(crate) fn sanitize_redirect_authority(
    raw_host: Option<&str>,
    local_addr: Option<SocketAddr>,
) -> String {
    let fallback = local_addr
        .map(format_socket_authority)
        .unwrap_or_else(|| "127.0.0.1".to_string());
    let Some(host) = raw_host.map(str::trim).filter(|h| !h.is_empty()) else {
        return fallback;
    };
    if host.len() > 255
        || host.bytes().any(|b| {
            b.is_ascii_control()
                || b.is_ascii_whitespace()
                || matches!(b, b'/' | b'\\' | b'@' | b'?' | b'#')
        })
    {
        return fallback;
    }

    let (host_part, port_part) = if let Some(rest) = host.strip_prefix('[') {
        let Some((ipv6_str, after_bracket)) = rest.split_once(']') else {
            return fallback;
        };
        if ipv6_str.parse::<Ipv6Addr>().is_err() {
            return fallback;
        }
        let port = if after_bracket.is_empty() {
            None
        } else if let Some(port_str) = after_bracket.strip_prefix(':') {
            match port_str.parse::<u16>() {
                Ok(p) if p > 0 => Some(p),
                _ => return fallback,
            }
        } else {
            return fallback;
        };
        (format!("[{ipv6_str}]"), port)
    } else {
        let (name, port) = match host.rsplit_once(':') {
            Some((name, port_str)) if !name.contains(':') => match port_str.parse::<u16>() {
                Ok(p) if p > 0 => (name, Some(p)),
                _ => return fallback,
            },
            Some(_) => return fallback,
            None => (host, None),
        };
        if name.is_empty()
            || name.starts_with('-')
            || name.ends_with('-')
            || name.starts_with('.')
            || name.ends_with('.')
            || name.contains("..")
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
        {
            return fallback;
        }
        (name.to_string(), port)
    };

    match (port_part, local_addr.map(|addr| addr.port())) {
        (Some(port), _) => format!("{host_part}:{port}"),
        (None, Some(local_port)) if local_port != 443 => format!("{host_part}:{local_port}"),
        (None, _) => host_part,
    }
}

fn build_plaintext_http_response(head: &[u8], local_addr: Option<SocketAddr>) -> Vec<u8> {
    let text = String::from_utf8_lossy(head);
    let mut lines = text.lines();
    let request_line = lines.next().unwrap_or("");
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let raw_target = parts.next().unwrap_or("/");
    let mut host_header: Option<&str> = None;
    for line in lines {
        let line = line.trim_end_matches('\r');
        if line.is_empty() {
            break;
        }
        if let Some((name, val)) = line.split_once(':')
            && name.trim().eq_ignore_ascii_case("host")
        {
            host_header = Some(val.trim());
            break;
        }
    }

    if matches!(method, "GET" | "HEAD") {
        let authority = sanitize_redirect_authority(host_header, local_addr);
        let target = sanitize_redirect_target(raw_target);
        format!(
            "HTTP/1.1 307 Temporary Redirect\r\nLocation: https://{authority}{target}\r\nCache-Control: no-store\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
        )
        .into_bytes()
    } else {
        const BODY: &str = r#"{"error":{"message":"Plaintext HTTP request was sent to an HTTPS (TLS) listener. Use https:// instead of http://.","type":"invalid_request_error","code":"https_required"}}"#;
        format!(
            "HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nCache-Control: no-store\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{BODY}",
            BODY.len()
        )
        .into_bytes()
    }
}

async fn handle_plaintext_http_on_tls_port(mut stream: TcpStream) {
    let local_addr = stream.local_addr().ok();
    let _ = tokio::time::timeout(PLAINTEXT_REDIRECT_IO_TIMEOUT, async move {
        let mut buf = Vec::with_capacity(512);
        let mut chunk = [0u8; 512];
        while buf.len() < MAX_PLAINTEXT_HTTP_HEAD_BYTES {
            let max_read = (MAX_PLAINTEXT_HTTP_HEAD_BYTES - buf.len()).min(chunk.len());
            match stream.read(&mut chunk[..max_read]).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    buf.extend_from_slice(&chunk[..n]);
                    if buf.windows(4).any(|w| w == b"\r\n\r\n")
                        || buf.windows(2).any(|w| w == b"\n\n")
                    {
                        break;
                    }
                }
            }
        }
        let response = build_plaintext_http_response(&buf, local_addr);
        let _ = stream.write_all(&response).await;
        let _ = stream.shutdown().await;
    })
    .await;
}

/// Live-swappable inbound `TlsAcceptor` shared between [`TlsListener`] and
/// live configuration reload (`config_application.rs`).
#[derive(Clone)]
pub struct DynamicTlsAcceptor {
    inner: Arc<RwLock<TlsAcceptor>>,
}

impl DynamicTlsAcceptor {
    pub fn new(acceptor: TlsAcceptor) -> Self {
        Self {
            inner: Arc::new(RwLock::new(acceptor)),
        }
    }

    pub fn current(&self) -> TlsAcceptor {
        self.inner
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    pub fn replace(&self, acceptor: TlsAcceptor) {
        *self
            .inner
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = acceptor;
    }
}

/// Build a `TlsAcceptor` from `ProxyTlsConfig` using the pure-Rust `ring` +
/// FIPS 203 `X25519MLKEM768` (or classical ECDHE opt-out) `CryptoProvider`,
/// reading certificate and private key through protected bounded file helpers.
pub async fn build_tls_acceptor(tls: &ProxyTlsConfig) -> Result<TlsAcceptor, String> {
    let max_tls_bytes = mw_core::sensitive_file::MAX_TRACKED_CONFIG_BYTES;
    let cert_bytes = mw_core::sensitive_file::read_bounded_regular_file_async(
        std::path::Path::new(&tls.cert_path),
        max_tls_bytes,
    )
    .await
    .map_err(|error| {
        format!(
            "failed to read proxy.tls.cert_path {}: {error}",
            tls.cert_path
        )
    })?;
    let key_bytes = mw_core::sensitive_file::read_sensitive_file_async(
        std::path::Path::new(&tls.key_path),
        max_tls_bytes,
    )
    .await
    .map_err(|error| {
        format!(
            "failed to read proxy.tls.key_path {}: {error}",
            tls.key_path
        )
    })?;
    build_tls_acceptor_from_pem(
        &cert_bytes,
        key_bytes.as_slice(),
        tls.post_quantum_key_exchange,
    )
}

/// Build a `TlsAcceptor` from in-memory PEM certificate chain and private key bytes.
pub fn build_tls_acceptor_from_pem(
    cert_bytes: &[u8],
    key_bytes: &[u8],
    post_quantum_key_exchange: bool,
) -> Result<TlsAcceptor, String> {
    let certs = CertificateDer::pem_slice_iter(cert_bytes)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| format!("failed to parse TLS certificate PEM: {error}"))?;
    if certs.is_empty() {
        return Err("TLS certificate PEM did not contain any certificates".into());
    }
    let key = PrivateKeyDer::from_pem_slice(key_bytes)
        .map_err(|error| format!("failed to parse TLS private key PEM: {error}"))?;
    let server_config = ServerConfig::builder_with_provider(mw_wrapper::tls::crypto_provider(
        post_quantum_key_exchange,
    ))
    .with_safe_default_protocol_versions()
    .map_err(|error| format!("failed to choose TLS protocol versions: {error}"))?
    .with_no_client_auth()
    .with_single_cert(certs, key)
    .map_err(|error| format!("failed to build TLS server config: {error}"))?;

    Ok(TlsAcceptor::from(Arc::new(server_config)))
}

/// Non-blocking, timeout- and concurrency-bounded `axum::serve::Listener` for
/// inbound HTTPS connections.
pub struct TlsListener {
    local_addr: SocketAddr,
    ready_rx: mpsc::Receiver<(TlsStream<TcpStream>, PeerConnectAddr)>,
    accept_task: JoinHandle<()>,
}

impl TlsListener {
    pub fn new(
        listener: TcpListener,
        acceptor: DynamicTlsAcceptor,
        handshake_timeout: Duration,
        max_in_flight_handshakes: usize,
    ) -> std::io::Result<Self> {
        let local_addr = listener.local_addr()?;
        let max_in_flight = max_in_flight_handshakes.max(1);
        let (ready_tx, ready_rx) = mpsc::channel(max_in_flight.min(256));
        let semaphore = Arc::new(Semaphore::new(max_in_flight));

        let accept_task = tokio::spawn(async move {
            loop {
                let (stream, addr) = match listener.accept().await {
                    Ok(value) => value,
                    Err(error) => {
                        tracing::warn!(%error, "TCP accept failed");
                        tokio::time::sleep(Duration::from_millis(200)).await;
                        continue;
                    }
                };

                let Ok(permit) = semaphore.clone().try_acquire_owned() else {
                    tracing::warn!(
                        %addr,
                        max_in_flight,
                        "TLS handshake concurrency limit reached; dropping stalled/excess connection"
                    );
                    drop(stream);
                    continue;
                };

                let current_acceptor = acceptor.current();
                let tx = ready_tx.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    let mut peek_buf = [0u8; 8];
                    match tokio::time::timeout(handshake_timeout, stream.peek(&mut peek_buf)).await
                    {
                        Ok(Ok(0)) => return,
                        Ok(Ok(_)) if is_ascii_http_method_lead(peek_buf[0]) => {
                            tracing::debug!(
                                %addr,
                                "plaintext HTTP received on TLS port; sending HTTPS redirect/error"
                            );
                            handle_plaintext_http_on_tls_port(stream).await;
                            return;
                        }
                        Ok(Ok(_)) => {}
                        Ok(Err(error)) => {
                            tracing::warn!(%addr, %error, "TCP peek before TLS handshake failed");
                            return;
                        }
                        Err(_) => {
                            tracing::warn!(
                                %addr,
                                timeout_secs = handshake_timeout.as_secs(),
                                "TLS handshake timed out"
                            );
                            return;
                        }
                    }
                    match tokio::time::timeout(handshake_timeout, current_acceptor.accept(stream))
                        .await
                    {
                        Ok(Ok(tls_stream)) => {
                            let _ = tx.send((tls_stream, PeerConnectAddr(addr))).await;
                        }
                        Ok(Err(error)) => {
                            tracing::warn!(%addr, %error, "TLS handshake failed");
                        }
                        Err(_) => {
                            tracing::warn!(
                                %addr,
                                timeout_secs = handshake_timeout.as_secs(),
                                "TLS handshake timed out"
                            );
                        }
                    }
                });
            }
        });

        Ok(Self {
            local_addr,
            ready_rx,
            accept_task,
        })
    }
}

impl Drop for TlsListener {
    fn drop(&mut self) {
        self.accept_task.abort();
    }
}

impl axum::serve::Listener for TlsListener {
    type Io = TlsStream<TcpStream>;
    type Addr = PeerConnectAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        match self.ready_rx.recv().await {
            Some(accepted) => accepted,
            None => {
                tracing::error!(
                    local_addr = %self.local_addr,
                    "TLS accept task exited unexpectedly; stopping listener"
                );
                panic!("TLS accept task exited unexpectedly");
            }
        }
    }

    fn local_addr(&self) -> std::io::Result<Self::Addr> {
        Ok(PeerConnectAddr(self.local_addr))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::serve::Listener;
    use tokio_rustls::TlsConnector;
    use tokio_rustls::rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer, ServerName};
    use tokio_rustls::rustls::{ClientConfig, RootCertStore};

    fn test_ecdsa_acceptor() -> (TlsAcceptor, CertificateDer<'static>) {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
            .expect("ECDSA P-256 keypair");
        let mut params =
            rcgen::CertificateParams::new(vec!["localhost".to_string()]).expect("cert params");
        params
            .subject_alt_names
            .push(rcgen::SanType::IpAddress(IpAddr::V4(
                std::net::Ipv4Addr::LOCALHOST,
            )));
        let cert = params.self_signed(&key).expect("self-signed ECDSA cert");
        let cert_der = cert.der().clone();
        let key_der = PrivateKeyDer::from(PrivatePkcs8KeyDer::from(key.serialize_der()));
        let server_cfg =
            ServerConfig::builder_with_provider(mw_wrapper::tls::pqc_crypto_provider())
                .with_safe_default_protocol_versions()
                .expect("protocol versions")
                .with_no_client_auth()
                .with_single_cert(vec![cert_der.clone()], key_der)
                .expect("server cert");
        (TlsAcceptor::from(Arc::new(server_cfg)), cert_der)
    }

    #[tokio::test]
    async fn plaintext_http_get_on_tls_listener_redirects_to_https_preserving_host_and_path() {
        let (acceptor, cert_der) = test_ecdsa_acceptor();
        let tcp = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = tcp.local_addr().expect("addr");
        let mut tls_listener = TlsListener::new(
            tcp,
            DynamicTlsAcceptor::new(acceptor),
            Duration::from_secs(5),
            16,
        )
        .expect("tls listener");

        let mut raw_get = TcpStream::connect(addr).await.expect("connect");
        raw_get
            .write_all(b"GET / HTTP/1.1\r\nHost: 192.168.1.2:3758\r\n\r\n")
            .await
            .expect("write");
        let mut resp = String::new();
        raw_get.read_to_string(&mut resp).await.expect("read");
        assert!(
            resp.starts_with("HTTP/1.1 307 Temporary Redirect\r\n"),
            "expected 307 redirect, got: {resp:?}"
        );
        assert!(
            resp.contains("Location: https://192.168.1.2:3758/\r\n"),
            "expected https Location header, got: {resp:?}"
        );

        let mut raw_post = TcpStream::connect(addr).await.expect("connect");
        raw_post
            .write_all(b"POST /v1/chat/completions HTTP/1.1\r\nHost: 192.168.1.2:3758\r\nContent-Length: 2\r\n\r\n{}")
            .await
            .expect("write");
        let mut resp_post = String::new();
        raw_post.read_to_string(&mut resp_post).await.expect("read");
        assert!(
            resp_post.starts_with("HTTP/1.1 400 Bad Request\r\n"),
            "expected 400 Bad Request for plaintext POST, got: {resp_post:?}"
        );
        assert!(
            resp_post.contains("https_required"),
            "expected https_required code, got: {resp_post:?}"
        );

        let mut roots = RootCertStore::empty();
        roots.add(cert_der).expect("add root");
        let client_cfg =
            ClientConfig::builder_with_provider(mw_wrapper::tls::pqc_crypto_provider())
                .with_safe_default_protocol_versions()
                .expect("protocol versions")
                .with_root_certificates(roots)
                .with_no_client_auth();
        let connector = TlsConnector::from(Arc::new(client_cfg));
        let client_task = tokio::spawn(async move {
            let tcp_client = TcpStream::connect(addr).await.expect("tls connect");
            let server_name = ServerName::try_from("localhost").expect("server name");
            let mut tls_client = connector
                .connect(server_name, tcp_client)
                .await
                .expect("tls handshake");
            tls_client.write_all(b"ping").await.expect("write ping");
            let mut pong = [0u8; 4];
            tls_client.read_exact(&mut pong).await.expect("read pong");
            assert_eq!(&pong, b"pong");
        });
        let (mut server_tls, _) = tls_listener.accept().await;
        let mut ping = [0u8; 4];
        server_tls.read_exact(&mut ping).await.expect("read ping");
        assert_eq!(&ping, b"ping");
        server_tls.write_all(b"pong").await.expect("write pong");
        client_task.await.expect("client task");
    }

    #[test]
    fn seeded_property_redirect_never_allows_open_redirect_or_header_injection() {
        let mut state: u64 = 0x5EED_2026_1229_3758;
        let mut next_u64 = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let host_pool = [
            "192.168.1.2:3758",
            "modelwarden.local:3758",
            "nas.lan",
            "[::1]:3758",
            "[::1]",
            "evil.test/steal",
            "user@evil.test:3758",
            "evil.test\r\nSet-Cookie: a=1",
            "evil.test\\path",
            "evil.test?x=1",
            "evil.test#frag",
            "bad host:3758",
            "-bad.host:3758",
            "bad..host:3758",
            "192.168.1.2:0",
            "192.168.1.2:99999",
            "",
        ];
        let target_pool = [
            "/",
            "/admin/routing?tab=1&x=2",
            "//evil.test/phish",
            "/\\evil.test/phish",
            "https://evil.test/",
            "/admin\r\nX-Injected: 1",
            "/admin\nX-Injected: 1",
            "/path with spaces",
            "/path\\backslash",
            "/\x00null",
            "",
        ];
        let local: SocketAddr = "192.168.1.2:3758".parse().unwrap();
        for case_idx in 0..500u32 {
            let raw_host = host_pool[(next_u64() as usize) % host_pool.len()];
            let raw_target = target_pool[(next_u64() as usize) % target_pool.len()];
            let req = format!("GET {raw_target} HTTP/1.1\r\nHost: {raw_host}\r\n\r\n");
            let resp =
                String::from_utf8(build_plaintext_http_response(req.as_bytes(), Some(local)))
                    .expect("utf8");
            let loc = resp
                .lines()
                .find_map(|line| line.strip_prefix("Location: "))
                .unwrap_or_else(|| panic!("seed case {case_idx} missing Location: {resp:?}"));
            assert!(
                loc.starts_with("https://"),
                "seed case {case_idx}: Location must be https://, got {loc:?}"
            );
            assert!(
                !loc.contains('\r') && !loc.contains('\n'),
                "seed case {case_idx}: CRLF injection in {loc:?}"
            );
            let after_scheme = loc.strip_prefix("https://").unwrap();
            let slash_idx = after_scheme
                .find('/')
                .unwrap_or_else(|| panic!("seed case {case_idx}: missing slash in {loc:?}"));
            let authority = &after_scheme[..slash_idx];
            let path = &after_scheme[slash_idx..];
            assert!(
                !authority.contains('@')
                    && !authority.contains('\\')
                    && !authority.contains('?')
                    && !authority.contains('#'),
                "seed case {case_idx}: unsafe authority {authority:?} from host {raw_host:?}"
            );
            assert!(
                path.starts_with('/') && !path.starts_with("//") && !path.starts_with("/\\"),
                "seed case {case_idx}: open-redirect path {path:?} from target {raw_target:?}"
            );
        }
    }
}
