//! End-to-end TLS 1.3 post-quantum hybrid (`X25519MLKEM768`) handshake tests.
//!
//! Verifies:
//! 1. `mw_wrapper::tls::pqc_crypto_provider()` negotiates `NamedGroup::X25519MLKEM768`
//!    over TLS 1.3 with an ECDSA P-256 certificate (zero RSA).
//! 2. Classical `ring`-only TLS 1.3 clients fall back seamlessly to `NamedGroup::X25519`.
//! 3. `reqwest` outbound client negotiates `NamedGroup::X25519MLKEM768` when PQC default is installed.
//! 4. Classical opt-out (`crypto_provider(false)`) omits `X25519MLKEM768` and negotiates `X25519`.

use std::sync::Arc;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::rustls::pki_types::{
    CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName,
};
use tokio_rustls::rustls::{
    ClientConfig, NamedGroup, ProtocolVersion, RootCertStore, ServerConfig,
};
use tokio_rustls::{TlsAcceptor, TlsConnector};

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
async fn tls13_negotiates_x25519mlkem768_over_ecdsa_p256() {
    let (cert, key) = ecdsa_p256_localhost_cert();

    let server_cfg = ServerConfig::builder_with_provider(mw_wrapper::tls::pqc_crypto_provider())
        .with_safe_default_protocol_versions()
        .expect("server protocol versions")
        .with_no_client_auth()
        .with_single_cert(vec![cert.clone()], key)
        .expect("server single cert");
    let acceptor = TlsAcceptor::from(Arc::new(server_cfg));

    let mut roots = RootCertStore::empty();
    roots.add(cert).expect("add root");
    let client_cfg = ClientConfig::builder_with_provider(mw_wrapper::tls::pqc_crypto_provider())
        .with_safe_default_protocol_versions()
        .expect("client protocol versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(client_cfg));

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local_addr");

    let server_task = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.expect("accept");
        let mut tls = acceptor.accept(tcp).await.expect("tls accept");
        let (_, conn) = tls.get_ref();
        assert_eq!(conn.protocol_version(), Some(ProtocolVersion::TLSv1_3));
        assert_eq!(
            conn.negotiated_key_exchange_group().map(|g| g.name()),
            Some(NamedGroup::X25519MLKEM768)
        );
        let mut buf = [0u8; 4];
        tls.read_exact(&mut buf).await.expect("read ping");
        assert_eq!(&buf, b"ping");
        tls.write_all(b"pong").await.expect("write pong");
        tls.shutdown().await.expect("shutdown");
    });

    let tcp = TcpStream::connect(addr).await.expect("connect");
    let server_name = ServerName::try_from("localhost").expect("server name");
    let mut tls = connector
        .connect(server_name, tcp)
        .await
        .expect("tls connect");
    let (_, conn) = tls.get_ref();
    assert_eq!(conn.protocol_version(), Some(ProtocolVersion::TLSv1_3));
    assert_eq!(
        conn.negotiated_key_exchange_group().map(|g| g.name()),
        Some(NamedGroup::X25519MLKEM768)
    );
    tls.write_all(b"ping").await.expect("write ping");
    let mut buf = [0u8; 4];
    tls.read_exact(&mut buf).await.expect("read pong");
    assert_eq!(&buf, b"pong");
    server_task.await.expect("server task");
}

#[tokio::test]
async fn pqc_server_falls_back_to_x25519_for_classical_clients() {
    let (cert, key) = ecdsa_p256_localhost_cert();

    let server_cfg = ServerConfig::builder_with_provider(mw_wrapper::tls::pqc_crypto_provider())
        .with_safe_default_protocol_versions()
        .expect("server protocol versions")
        .with_no_client_auth()
        .with_single_cert(vec![cert.clone()], key)
        .expect("server single cert");
    let acceptor = TlsAcceptor::from(Arc::new(server_cfg));

    let mut roots = RootCertStore::empty();
    roots.add(cert).expect("add root");
    let classical_provider = Arc::new(tokio_rustls::rustls::crypto::ring::default_provider());
    let client_cfg = ClientConfig::builder_with_provider(classical_provider)
        .with_safe_default_protocol_versions()
        .expect("client protocol versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(client_cfg));

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local_addr");

    let server_task = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.expect("accept");
        let tls = acceptor.accept(tcp).await.expect("tls accept");
        let (_, conn) = tls.get_ref();
        assert_eq!(conn.protocol_version(), Some(ProtocolVersion::TLSv1_3));
        assert_eq!(
            conn.negotiated_key_exchange_group().map(|g| g.name()),
            Some(NamedGroup::X25519)
        );
    });

    let tcp = TcpStream::connect(addr).await.expect("connect");
    let server_name = ServerName::try_from("localhost").expect("server name");
    let tls = connector
        .connect(server_name, tcp)
        .await
        .expect("tls connect");
    let (_, conn) = tls.get_ref();
    assert_eq!(
        conn.negotiated_key_exchange_group().map(|g| g.name()),
        Some(NamedGroup::X25519)
    );
    server_task.await.expect("server task");
}

#[tokio::test]
async fn reqwest_outbound_client_negotiates_x25519mlkem768_when_pqc_default_installed() {
    mw_wrapper::tls::install_default_pqc_provider();
    let (cert, key) = ecdsa_p256_localhost_cert();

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
            Some(NamedGroup::X25519MLKEM768)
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
}

#[tokio::test]
async fn classical_opt_out_omits_x25519mlkem768_and_negotiates_x25519() {
    let (cert, key) = ecdsa_p256_localhost_cert();

    // Server configured with PQC opt-out (`crypto_provider(false)`) while client offers PQC.
    let server_cfg = ServerConfig::builder_with_provider(mw_wrapper::tls::crypto_provider(false))
        .with_safe_default_protocol_versions()
        .expect("server protocol versions")
        .with_no_client_auth()
        .with_single_cert(vec![cert.clone()], key)
        .expect("server single cert");
    let acceptor = TlsAcceptor::from(Arc::new(server_cfg));

    let mut roots = RootCertStore::empty();
    roots.add(cert).expect("add root");
    let client_cfg = ClientConfig::builder_with_provider(mw_wrapper::tls::crypto_provider(true))
        .with_safe_default_protocol_versions()
        .expect("client protocol versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(client_cfg));

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local_addr");

    let server_task = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.expect("accept");
        let tls = acceptor.accept(tcp).await.expect("tls accept");
        let (_, conn) = tls.get_ref();
        assert_eq!(conn.protocol_version(), Some(ProtocolVersion::TLSv1_3));
        assert_eq!(
            conn.negotiated_key_exchange_group().map(|g| g.name()),
            Some(NamedGroup::X25519)
        );
    });

    let tcp = TcpStream::connect(addr).await.expect("connect");
    let server_name = ServerName::try_from("localhost").expect("server name");
    let tls = connector
        .connect(server_name, tcp)
        .await
        .expect("tls connect");
    let (_, conn) = tls.get_ref();
    assert_eq!(conn.protocol_version(), Some(ProtocolVersion::TLSv1_3));
    assert_eq!(
        conn.negotiated_key_exchange_group().map(|g| g.name()),
        Some(NamedGroup::X25519)
    );
    server_task.await.expect("server task");
}
