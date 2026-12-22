//! Non-blocking, timeout-bounded, concurrency-bounded, live-reloadable TLS
//! listener for `mw-proxy` (Antinomy #013 Bugs 4 & 9).
//!
//! Spawns each incoming TCP connection's TLS handshake in its own task bounded
//! by [`TLS_HANDSHAKE_TIMEOUT`] and a [`tokio::sync::Semaphore`] permit so a
//! single stalled TCP socket (or slow-loris burst) can NEVER freeze `/v1/*` or
//! `/admin/*` accepts. Supports live `ServerConfig` replacement via
//! [`DynamicTlsAcceptor`] so toggling `proxy.tls.post_quantum_key_exchange`
//! takes effect immediately on the very next TLS handshake without restarting.

use std::net::SocketAddr;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use mw_core::config::ProxyTlsConfig;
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
