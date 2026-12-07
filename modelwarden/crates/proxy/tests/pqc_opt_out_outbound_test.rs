//! End-to-end outbound opt-out TLS 1.3 handshake test (`post_quantum_key_exchange = false`).
//!
//! Runs in its own integration test binary because `rustls::crypto::CryptoProvider::install_default`
//! is process-global. Verifies that after `mw_wrapper::tls::install_default_provider(false)`:
//! 1. `default_provider_has_pqc()` reports `Some(false)` and `active_crypto_provider()` omits
//!    `NamedGroup::X25519MLKEM768` (covering both `reqwest` outbound HTTPS and remote wrapper `wss://`).
//! 2. A real `reqwest::Client` connecting to a PQC-capable TLS 1.3 server (`pqc_crypto_provider()`,
//!    which selects `X25519MLKEM768` whenever offered) negotiates classical `NamedGroup::X25519`,
//!    proving the outbound ClientHello stopped offering the hybrid post-quantum share.

use std::sync::Arc;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio_rustls::rustls::{NamedGroup, ProtocolVersion, ServerConfig};

fn ecdsa_p256_localhost_cert() -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
    let key =
        rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("ECDSA P-256 keypair");
    let mut params =
        rcgen::CertificateParams::new(vec!["localhost".to_string()]).expect("certificate params");
    params
        .subject_alt_names
        .push(rcgen::SanType::IpAddress(std::net::IpAddr::V4(
            std::net::Ipv4Addr::LOCALHOST,
        )));
    let cert = params.self_signed(&key).expect("self-signed ECDSA cert");
    let cert_der = cert.der().clone();
    let key_der = PrivateKeyDer::from(PrivatePkcs8KeyDer::from(key.serialize_der()));
    (cert_der, key_der)
}

#[tokio::test]
async fn reqwest_outbound_client_omits_x25519mlkem768_when_pqc_opt_out_installed() {
    let installed_matches = mw_wrapper::tls::install_default_provider(false);

    let (cert, key) = ecdsa_p256_localhost_cert();

    // PQC-capable server: selects X25519MLKEM768 whenever a client offers it.
    let server_cfg = ServerConfig::builder_with_provider(mw_wrapper::tls::pqc_crypto_provider())
        .with_safe_default_protocol_versions()
        .expect("server protocol versions")
        .with_no_client_auth()
        .with_single_cert(vec![cert.clone()], key)
        .expect("server single cert");
    let acceptor = TlsAcceptor::from(Arc::new(server_cfg));

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local_addr");

    let server_task = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.expect("accept");
        let mut tls = acceptor.accept(tcp).await.expect("tls accept");
        let (_, conn) = tls.get_ref();
        assert_eq!(conn.protocol_version(), Some(ProtocolVersion::TLSv1_3));
        assert_eq!(
            conn.negotiated_key_exchange_group().map(|g| g.name()),
            Some(NamedGroup::X25519),
            "outbound client with post_quantum_key_exchange=false must negotiate classical X25519, not X25519MLKEM768"
        );
        let mut req_buf = [0u8; 256];
        let _ = tls.read(&mut req_buf).await;
        tls.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            .await
            .expect("write response");
        tls.shutdown().await.expect("shutdown");
    });

    let reqwest_cert = reqwest::Certificate::from_der(cert.as_ref()).expect("reqwest cert");
    let client = reqwest::Client::builder()
        .no_proxy()
        .add_root_certificate(reqwest_cert)
        .build()
        .expect("reqwest client");
    let resp = client
        .get(format!("https://127.0.0.1:{}/health", addr.port()))
        .send()
        .await
        .expect("reqwest GET");
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    assert_eq!(resp.text().await.expect("body"), "ok");
    server_task.await.expect("server task");

    assert!(
        installed_matches,
        "expected fresh process default provider install to match post_quantum=false"
    );
    assert_eq!(mw_wrapper::tls::default_provider_has_pqc(), Some(false));
    assert!(
        !mw_wrapper::tls::active_crypto_provider()
            .kx_groups
            .iter()
            .any(|g| g.name() == NamedGroup::X25519MLKEM768),
        "active_crypto_provider() must omit X25519MLKEM768 after opt-out install"
    );
    // A subsequent conflicting install must report mismatch (false) rather than silently succeeding.
    assert!(
        !mw_wrapper::tls::install_default_provider(true),
        "conflicting install after false must report mismatch"
    );
}
