//! An isolated server can ask the host for public HTTPS content. The only
//! authority is this launch's configured origins. No CONNECT or host sockets.
//! Server requests are demultiplexed before client response matching.
use base64::{Engine as _, engine::general_purpose::STANDARD};
use mw_core::egress::{self, TrustZone};
use reqwest::Url;
use serde_json::{Value, json};
use std::time::Duration;
use tokio::{sync::mpsc, task::JoinSet};

pub(super) const METHOD: &str = "modelwarden/https/get";
const MAX_BODY: usize = 1024 * 1024;
const DEADLINE: Duration = Duration::from_secs(15);
type Refusal = &'static str;

pub(super) struct Broker {
    origins: Vec<String>,
    work: JoinSet<()>,
    next: tokio::time::Instant,
}

impl Broker {
    pub(super) fn new(grants: &[String]) -> Self {
        Self {
            origins: grants
                .iter()
                .map(|s| s.trim_end_matches('/').to_owned())
                .collect(),
            work: JoinSet::new(),
            next: tokio::time::Instant::now(),
        }
    }

    fn destination(&self, params: &Value) -> Result<Url, Refusal> {
        let obj = params
            .as_object()
            .filter(|v| v.len() == 1)
            .ok_or("invalid request")?;
        let raw = obj
            .get("url")
            .and_then(Value::as_str)
            .ok_or("invalid request")?;
        let url = egress::validate_http_url(raw, TrustZone::PublicStrict, egress::self_listener())
            .map_err(|_| "invalid destination")?;
        if url.scheme() != "https"
            || url.fragment().is_some()
            || !self.origins.contains(&url.origin().ascii_serialization())
        {
            return Err("origin not granted");
        }
        Ok(url)
    }

    pub(super) fn submit(&mut self, id: Value, params: &Value, replies: &mpsc::Sender<Value>) {
        while self.work.try_join_next().is_some() {}
        let destination = self.destination(params);
        let now = tokio::time::Instant::now();
        let url = match destination {
            Ok(url) if self.work.is_empty() && now >= self.next => url,
            other => {
                let cause = other.err().unwrap_or("broker busy");
                tracing::info!(target:"mw_mcp_egress",decision="refused",cause);
                let _ = replies.try_send(refusal(&id, cause));
                return;
            }
        };
        // One active transfer and at most one start per second per child.
        self.next = now + Duration::from_secs(1);
        let replies = replies.clone();
        self.work.spawn(async move {
            let origin = url.origin().ascii_serialization();
            let result = tokio::time::timeout(DEADLINE, get(url))
                .await
                .unwrap_or(Err("deadline exceeded"));
            let reply = match result {
                Ok(content) => {
                    tracing::info!(target:"mw_mcp_egress",%origin,decision="served");
                    json!({"jsonrpc":"2.0","id":id,"result":content})
                }
                Err(cause) => {
                    tracing::info!(target:"mw_mcp_egress",%origin,decision="refused",cause);
                    refusal(&id, cause)
                }
            };
            let _ = replies.send(reply).await;
        });
    }
}
fn refusal(id: &Value, why: Refusal) -> Value {
    json!({"jsonrpc":"2.0","id":id,"error":{"code":-32003,"message":why}})
}

async fn get(url: Url) -> Result<Value, Refusal> {
    let host = url.host_str().ok_or("invalid destination")?;
    let port = url.port_or_known_default().ok_or("invalid destination")?;
    let addresses = egress::resolve_and_validate_socket_addrs(
        host,
        port,
        TrustZone::PublicStrict,
        egress::self_listener(),
        &egress::SystemDnsLookup,
    )
    .await
    .map_err(|_| "address refused")?;
    if addresses.is_empty() {
        return Err("no usable address");
    }
    // A fresh client binds this one transfer to this one checked answer.
    // No ambient proxy, cookies, headers, custom roots or automatic redirects.
    let client = reqwest::Client::builder()
        .https_only(true)
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .resolve_to_addrs(host, &addresses)
        .timeout(DEADLINE)
        .build()
        .map_err(|_| "transport unavailable")?;
    receive(client, url).await
}

async fn receive(client: reqwest::Client, url: Url) -> Result<Value, Refusal> {
    let mut res = client.get(url).send().await.map_err(|_| "request failed")?;
    if res.status().is_redirection() {
        return Err("redirect refused");
    }
    let mut body = Vec::new();
    while let Some(chunk) = res.chunk().await.map_err(|_| "read failed")? {
        if chunk.len() > MAX_BODY - body.len() {
            return Err("response too large");
        }
        body.extend_from_slice(&chunk);
    }
    Ok(json!({"status":res.status().as_u16(),"body_base64":STANDARD.encode(body)}))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_grants_have_no_ambient_authority() {
        let req = |url: &str| json!({"url":url});
        let broker = Broker::new(&["https://example.test".into()]);
        let allowed = req("https://example.test/notes?cursor=2");
        assert!(broker.destination(&allowed).is_ok());
        assert!(Broker::new(&[]).destination(&allowed).is_err());
        assert!(
            Broker::new(&["https://elsewhere.test".into()])
                .destination(&allowed)
                .is_err()
        );
        assert!(
            broker
                .destination(&json!({"url":"https://example.test","headers":{}}))
                .is_err()
        );
        for url in [
            "https://example.test:444/",
            "http://example.test",
            "https://example.test.evil.test",
            "https://127.0.0.1/",
            "https://[::1]/",
            "https://10.1.1.1/",
            "https://169.254.169.254/",
        ] {
            assert!(broker.destination(&req(url)).is_err());
        }
    }

    #[tokio::test]
    async fn local_peer_proves_delivery_and_redirect_refusal() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        for (status, ok) in [("200 OK", true), ("302 Found", false)] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let peer = tokio::spawn(async move {
                let (mut client, _) = listener.accept().await.unwrap();
                let mut buf = [0; 1024];
                let size = client.read(&mut buf).await.unwrap();
                assert!(String::from_utf8_lossy(&buf[..size]).starts_with("GET /notes "));
                let reply = format!(
                    "HTTP/1.1 {status}\r\nLocation: https://ungranted.test/\r\nContent-Length: 4\r\nConnection: close\r\n\r\nsafe"
                );
                client.write_all(reply.as_bytes()).await.unwrap();
            });
            // Only the transport test can supply an HTTP client and a loopback URL.
            let client = reqwest::Client::builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .unwrap();
            let result =
                receive(client, Url::parse(&format!("http://{addr}/notes")).unwrap()).await;
            peer.await.unwrap();
            if ok {
                assert_eq!(result.unwrap()["body_base64"], "c2FmZQ==");
            } else {
                assert_eq!(result.unwrap_err(), "redirect refused");
            }
        }
    }

    #[tokio::test]
    async fn approved_tls_name_uses_the_checked_peer_and_mixed_answers_are_refused() {
        use std::{io, sync::Arc};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio_rustls::{
            TlsAcceptor,
            rustls::{ServerConfig, pki_types::PrivatePkcs8KeyDer},
        };
        struct Mixed;
        #[async_trait::async_trait]
        impl egress::DnsLookup for Mixed {
            async fn lookup(&self, _host: &str) -> io::Result<Vec<std::net::IpAddr>> {
                Ok(vec!["1.1.1.1".parse().unwrap(), "::1".parse().unwrap()])
            }
        }
        let host = "files.example.test";
        assert!(
            egress::resolve_and_validate_socket_addrs(
                host,
                443,
                TrustZone::PublicStrict,
                None,
                &Mixed
            )
            .await
            .is_err()
        );
        let pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let cert = rcgen::CertificateParams::new(vec![host.to_owned()])
            .unwrap()
            .self_signed(&pair)
            .unwrap();
        let key = PrivatePkcs8KeyDer::from(pair.serialize_der());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let config = ServerConfig::builder_with_provider(mw_core::tls::pqc_crypto_provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert.der().clone()], key.into())
            .unwrap();
        let peer = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let mut tls = TlsAcceptor::from(Arc::new(config))
                .accept(socket)
                .await
                .unwrap();
            let mut buf = [0; 1024];
            let n = tls.read(&mut buf).await.unwrap();
            assert!(String::from_utf8_lossy(&buf[..n]).starts_with("GET /notes "));
            tls.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nsafe")
                .await
                .unwrap();
            tls.shutdown().await.unwrap();
        });
        let origin = format!("https://{host}:{}", addr.port());
        let broker = Broker::new(std::slice::from_ref(&origin));
        let url = broker
            .destination(&json!({"url":format!("{origin}/notes")}))
            .unwrap();
        let client = reqwest::Client::builder()
            .https_only(true)
            .no_proxy()
            .add_root_certificate(reqwest::Certificate::from_der(cert.der()).unwrap())
            .resolve_to_addrs(host, &[addr])
            .redirect(reqwest::redirect::Policy::none())
            .timeout(DEADLINE)
            .build()
            .unwrap();
        assert_eq!(
            receive(client, url).await.unwrap()["body_base64"],
            "c2FmZQ=="
        );
        peer.await.unwrap();
    }
}
