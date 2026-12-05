//! Real SMTP AUTH acceptance with a disposable CA trusted only by a child test.
//! The release sender retains its normal certificate and hostname verification.
use super::{config, credential_directory};
use base64::{Engine, engine::general_purpose::STANDARD};
use mw_core::{
    config::ModelWardenConfig, credentials::SecretReference,
    notification_credentials::PreparedNotificationCredentials,
    sensitive_file::write_sensitive_file_async,
};
use mw_proxy::notifications::NotificationTestSendError;
use mw_proxy::notifications::send_test_notification;
use std::{path::Path, sync::Arc, time::Duration};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio_rustls::{
    TlsAcceptor,
    rustls::{self, pki_types::pem::PemObject},
};

const CHILD: &str = "MW_NOTIFICATION_SMTP_CHILD";
const PASSWORD_A: &str = " \tSMTP-pässword-A\n ";
const PASSWORD_B: &str = " \tSMTP-pässword-B\n ";

fn certificate_chain() -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let now = std::time::SystemTime::now();
    let mut ca_params = rcgen::CertificateParams::default();
    ca_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "ModelWarden disposable SMTP CA");
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Constrained(0));
    ca_params.key_usages = vec![
        rcgen::KeyUsagePurpose::KeyCertSign,
        rcgen::KeyUsagePurpose::CrlSign,
    ];
    ca_params.not_before = (now - Duration::from_secs(60)).into();
    ca_params.not_after = (now + Duration::from_secs(2 * 24 * 60 * 60)).into();
    let ca_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let ca = rcgen::CertifiedIssuer::self_signed(ca_params, ca_key).unwrap();

    let mut server_params =
        rcgen::CertificateParams::new(vec!["localhost".into(), "127.0.0.1".into()]).unwrap();
    server_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "localhost");
    server_params.is_ca = rcgen::IsCa::ExplicitNoCa;
    server_params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
    server_params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
    server_params.not_before = (now - Duration::from_secs(60)).into();
    server_params.not_after = (now + Duration::from_secs(2 * 24 * 60 * 60)).into();
    let server_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let server = server_params.signed_by(&server_key, &ca).unwrap();
    (
        ca.der().to_vec(),
        server.der().to_vec(),
        server_key.serialize_der(),
    )
}

fn pem_document(label: &str, der: &[u8]) -> String {
    let encoded = STANDARD.encode(der);
    let mut text = format!("-----BEGIN {label}-----\n");
    for line in encoded.as_bytes().chunks(64) {
        text.push_str(std::str::from_utf8(line).unwrap());
        text.push('\n');
    }
    text.push_str(&format!("-----END {label}-----\n"));
    text
}

async fn certificates(root: &Path) {
    // Fresh keys, a disposable CA and a server-only leaf; no external openssl
    // executable or changes to the host trust store are needed.
    let (ca, server, key) = certificate_chain();
    for (name, label, der) in [
        ("ca.pem", "CERTIFICATE", ca),
        ("server.pem", "CERTIFICATE", server),
        ("server.key", "PRIVATE KEY", key),
    ] {
        write_sensitive_file_async(&root.join(name), pem_document(label, &der).as_bytes())
            .await
            .unwrap();
    }
}

#[test]
fn smtp_certificate_chain_requires_its_ca_and_loopback_name() {
    use rustls::{
        CertificateError, Error,
        client::danger::ServerCertVerifier,
        pki_types::{CertificateDer, ServerName, UnixTime},
    };
    let (ca, leaf, key) = certificate_chain();
    let (other_ca, other_leaf, other_key) = certificate_chain();
    assert_ne!(ca, other_ca);
    assert_ne!(leaf, other_leaf);
    assert_ne!(key, other_key);
    let leaf = CertificateDer::from(leaf);
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let verifier_for = |ca: Vec<u8>| {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(CertificateDer::from(ca)).unwrap();
        rustls::client::WebPkiServerVerifier::builder_with_provider(
            Arc::new(roots),
            provider.clone(),
        )
        .build()
        .unwrap()
    };
    let verifier = verifier_for(ca);
    for name in ["localhost", "127.0.0.1"] {
        verifier
            .verify_server_cert(
                &leaf,
                &[],
                &ServerName::try_from(name).unwrap(),
                &[],
                UnixTime::now(),
            )
            .unwrap();
    }
    let wrong_name = ServerName::try_from("unrelated.invalid").unwrap();
    assert!(matches!(
        verifier.verify_server_cert(&leaf, &[], &wrong_name, &[], UnixTime::now()),
        Err(Error::InvalidCertificate(
            CertificateError::NotValidForName | CertificateError::NotValidForNameContext { .. }
        ))
    ));
    let loopback = ServerName::try_from("127.0.0.1").unwrap();
    assert!(matches!(
        verifier_for(other_ca).verify_server_cert(&leaf, &[], &loopback, &[], UnixTime::now()),
        Err(Error::InvalidCertificate(_))
    ));
    let expired = UnixTime::since_unix_epoch(Duration::from_secs(
        UnixTime::now().as_secs() + 3 * 24 * 60 * 60,
    ));
    assert!(matches!(
        verifier.verify_server_cert(&leaf, &[], &loopback, &[], expired),
        Err(Error::InvalidCertificate(
            CertificateError::Expired | CertificateError::ExpiredContext { .. }
        ))
    ));
}

async fn read_line<S: AsyncRead + Unpin>(io: &mut BufReader<S>) -> String {
    let mut line = String::new();
    let count = io.read_line(&mut line).await.unwrap();
    assert!(count > 0 && count <= 16384, "bounded SMTP command expected");
    line
}

async fn reply<S: AsyncRead + AsyncWrite + Unpin>(io: &mut BufReader<S>, bytes: &[u8]) {
    io.get_mut().write_all(bytes).await.unwrap();
    io.get_mut().flush().await.unwrap();
}

async fn receive(
    socket: tokio::net::TcpStream,
    acceptor: TlsAcceptor,
    expected: &'static str,
    reject: bool,
) {
    let mut plain = BufReader::new(socket);
    reply(&mut plain, b"220 localhost ESMTP fixture\r\n").await;
    assert!(read_line(&mut plain).await.starts_with("EHLO "));
    reply(&mut plain, b"250-localhost\r\n250 STARTTLS\r\n").await;
    assert_eq!(read_line(&mut plain).await, "STARTTLS\r\n");
    reply(&mut plain, b"220 Ready for TLS\r\n").await;
    assert!(plain.buffer().is_empty());
    let stream = acceptor.accept(plain.into_inner()).await.unwrap();
    let mut tls = BufReader::new(stream);
    assert!(read_line(&mut tls).await.starts_with("EHLO "));
    reply(&mut tls, b"250-localhost\r\n250 AUTH PLAIN\r\n").await;
    let auth = read_line(&mut tls).await;
    let encoded = auth
        .trim_end()
        .strip_prefix("AUTH PLAIN ")
        .expect("TLS AUTH PLAIN expected");
    let decoded = STANDARD.decode(encoded).unwrap();
    let fields: Vec<_> = decoded.split(|byte| *byte == 0).collect();
    assert_eq!(fields.len(), 3);
    assert_eq!(fields[1], b"smtp-fixture-user");
    assert_eq!(
        fields[2],
        expected.as_bytes(),
        "SMTP AUTH must preserve admitted password bytes"
    );
    reply(&mut tls, b"235 Authentication accepted\r\n").await;
    assert!(
        read_line(&mut tls)
            .await
            .starts_with("MAIL FROM:<sender@example.invalid>")
    );
    reply(&mut tls, b"250 Sender accepted\r\n").await;
    for recipient in ["one@example.invalid", "two@example.invalid"] {
        assert_eq!(
            read_line(&mut tls).await,
            format!("RCPT TO:<{recipient}>\r\n")
        );
        reply(&mut tls, b"250 Recipient accepted\r\n").await;
    }
    assert_eq!(read_line(&mut tls).await, "DATA\r\n");
    reply(&mut tls, b"354 End with a dot\r\n").await;
    let mut message = String::new();
    loop {
        let line = read_line(&mut tls).await;
        if line == ".\r\n" {
            break;
        }
        message.push_str(&line);
        assert!(message.len() <= 262144, "bounded SMTP message expected");
    }
    assert!(message.contains("Dashboard delivery test"));
    assert!(!message.contains("SMTP-p") && !message.contains("smtp-fixture-user"));
    if reject {
        reply(
            &mut tls,
            b"550 Delivery rejected PRIVATE_SMTP_RESPONSE_CANARY\r\n",
        )
        .await;
    } else {
        reply(&mut tls, b"250 Message accepted\r\n").await;
    }
    // Lettre closes the non-pooled connection with QUIT on successful send.
    let mut end = String::new();
    if tls.read_line(&mut end).await.unwrap_or_default() > 0 {
        assert_eq!(end, "QUIT\r\n");
        reply(&mut tls, b"221 Bye\r\n").await;
    }
}

async fn child(root: &Path) {
    let certificate =
        rustls::pki_types::CertificateDer::from_pem_file(root.join("server.pem")).unwrap();
    let key = rustls::pki_types::PrivateKeyDer::from_pem_file(root.join("server.key")).unwrap();
    let tls = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![certificate], key)
    .unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let peer = tokio::spawn(async move {
        let acceptor = TlsAcceptor::from(Arc::new(tls));
        for (password, reject) in [
            (PASSWORD_A, false),
            (PASSWORD_A, false),
            (PASSWORD_B, false),
            (PASSWORD_B, true),
        ] {
            tokio::time::timeout(Duration::from_secs(5), async {
                let (socket, _) = listener.accept().await.unwrap();
                receive(socket, acceptor.clone(), password, reject).await;
            })
            .await
            .unwrap();
        }
    });
    let source = root.join("smtp-password");
    write_sensitive_file_async(&source, PASSWORD_A.as_bytes())
        .await
        .unwrap();
    let mut cfg = ModelWardenConfig::default_valid();
    let mut ch = config("Email", "127.0.0.1");
    ch.smtp_port = Some(port);
    ch.smtp_username = Some("smtp-fixture-user".into());
    ch.smtp_password = None;
    ch.credential_refs.smtp_password = Some(SecretReference::File {
        path: source.clone(),
    });
    cfg.alerting.notification_channels = vec![ch];
    let admitted = Arc::new(PreparedNotificationCredentials::prepare_sync(&cfg));
    admitted.ensure_ready().unwrap();
    write_sensitive_file_async(&source, PASSWORD_B.as_bytes())
        .await
        .unwrap();
    cfg.alerting.notification_channels[0].timeout_ms = 3000;
    let retained = PreparedNotificationCredentials::prepare_update(&cfg, admitted.clone())
        .await
        .unwrap();
    assert!(Arc::ptr_eq(&admitted, &retained));
    let reloaded = PreparedNotificationCredentials::prepare_channel_reload(
        &cfg,
        retained.clone(),
        "synthetic-delivery-test",
    )
    .await
    .unwrap();
    std::fs::remove_file(&source).unwrap();
    assert!(
        PreparedNotificationCredentials::prepare_channel_reload(
            &cfg,
            reloaded.clone(),
            "synthetic-delivery-test"
        )
        .await
        .is_err()
    );
    let ch = &cfg.alerting.notification_channels[0];
    for prepared in [admitted, retained, reloaded.clone()] {
        send_test_notification(prepared.resolve(ch).unwrap())
            .await
            .unwrap();
    }
    let error = send_test_notification(reloaded.resolve(ch).unwrap())
        .await
        .unwrap_err();
    assert_eq!(error, NotificationTestSendError::Smtp);
    assert!(!error.as_str().contains("PRIVATE_SMTP_RESPONSE_CANARY"));
    assert!(!serde_json::to_string(&cfg).unwrap().contains("SMTP-p"));
    tokio::time::timeout(Duration::from_secs(5), peer)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn prepared_smtp_password_authenticates_over_verified_tls_after_reload_and_source_deletion() {
    if let Some(root) = std::env::var_os(CHILD) {
        child(Path::new(&root)).await;
        return;
    }
    let root = credential_directory();
    certificates(root.path()).await;
    let original_trust = std::env::var_os("SSL_CERT_FILE");
    let output = tokio::time::timeout(Duration::from_secs(25),
        tokio::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "notification_smtp::prepared_smtp_password_authenticates_over_verified_tls_after_reload_and_source_deletion", "--nocapture"])
            .env(CHILD, root.path()).env("SSL_CERT_FILE", root.path().join("ca.pem"))
            .env_remove("SSL_CERT_DIR").kill_on_drop(true).output()).await.unwrap().unwrap();
    assert_eq!(std::env::var_os("SSL_CERT_FILE"), original_trust);
    assert!(
        output.status.success(),
        "isolated TLS SMTP acceptance failed:\n{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("test result: ok. 1 passed; 0 failed"),
        "the isolated SMTP test must actually run"
    );
}
