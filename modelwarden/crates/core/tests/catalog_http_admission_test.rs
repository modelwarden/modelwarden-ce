use mw_core::catalog_http::{CatalogRequestError, get_catalog, get_catalog_checked};
use reqwest::{
    Client,
    header::{HeaderMap, HeaderValue},
};
use std::{
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};

const KEY: &str = "CORE_CATALOG_FIXTURE_KEY";
const REQUEST_BUDGET: Duration = Duration::from_secs(2);
type Receipts = Arc<Mutex<Vec<(String, String)>>>;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Refusal {
    Restricted,
}
fn client() -> Client {
    Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap()
}
fn headers() -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert("x-api-key", HeaderValue::from_static(KEY));
    headers
}
fn check_open(open: &AtomicBool) -> Result<(), Refusal> {
    if open.load(Ordering::SeqCst) {
        Ok(())
    } else {
        Err(Refusal::Restricted)
    }
}
/// Owns all sockets and work; no spawned per-connection tasks escape teardown.
struct Peer {
    url: String,
    receipts: Receipts,
    task: tokio::task::JoinHandle<()>,
}
impl Drop for Peer {
    fn drop(&mut self) {
        self.task.abort();
    }
}
impl Peer {
    async fn new(close_admission: Option<Arc<AtomicBool>>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/v1/models", listener.local_addr().unwrap());
        let receipts = Receipts::default();
        let captured = receipts.clone();
        let task = tokio::spawn(async move {
            loop {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut request = Vec::new();
                loop {
                    let mut chunk = [0_u8; 1024];
                    let count = socket.read(&mut chunk).await.unwrap();
                    if count == 0 {
                        break;
                    }
                    request.extend_from_slice(&chunk[..count]);
                    assert!(request.len() <= 16 * 1024);
                    if request.windows(4).any(|part| part == b"\r\n\r\n") {
                        break;
                    }
                }
                if request.is_empty() {
                    continue;
                }
                let request = String::from_utf8(request).unwrap();
                assert!(
                    request
                        .lines()
                        .next()
                        .unwrap()
                        .starts_with("GET /v1/models "),
                    "{request}"
                );
                let read_header = |name: &str| {
                    request
                        .lines()
                        .skip(1)
                        .filter_map(|line| line.split_once(':'))
                        .find(|(key, _)| key.eq_ignore_ascii_case(name))
                        .map(|(_, value)| value.trim().to_owned())
                        .unwrap_or_default()
                };
                let authorization = read_header("authorization");
                let api_key = read_header("x-api-key");
                captured
                    .lock()
                    .unwrap()
                    .push((authorization.clone(), api_key));
                let success = authorization == format!("Bearer {KEY}");
                let (status, challenge) = if success {
                    ("200 OK", "")
                } else {
                    // Admission closes before the client can receive the 401.
                    if let Some(open) = &close_admission {
                        open.store(false, Ordering::SeqCst);
                    }
                    (
                        "401 Unauthorized",
                        "www-authenticate: Bearer realm=\"models\"\r\n",
                    )
                };
                let body = r#"{"data":[{"id":"fixture-model"}]}"#;
                let response = format!(
                    "HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n{challenge}\r\n{body}",
                    body.len()
                );
                socket.write_all(response.as_bytes()).await.unwrap();
                socket.shutdown().await.unwrap();
            }
        });
        Self {
            url,
            receipts,
            task,
        }
    }
}
#[tokio::test]
async fn checked_catalog_refuses_initial_send() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/v1/models", listener.local_addr().unwrap());
    let result = get_catalog_checked(&client(), &url, headers(), true, REQUEST_BUDGET, &|| {
        Err::<(), _>(Refusal::Restricted)
    })
    .await;
    assert!(matches!(
        result,
        Err(CatalogRequestError::Refused(Refusal::Restricted))
    ));
    assert!(
        tokio::time::timeout(Duration::from_millis(100), listener.accept())
            .await
            .is_err(),
        "refused initial admission must send no request"
    );
}
#[tokio::test]
async fn checked_catalog_refuses_bearer_retry_after_challenge() {
    let open = Arc::new(AtomicBool::new(true));
    let peer = Peer::new(Some(open.clone())).await;
    let check = || check_open(&open);
    let result = get_catalog_checked(
        &client(),
        &peer.url,
        headers(),
        true,
        REQUEST_BUDGET,
        &check,
    )
    .await;
    assert!(!open.load(Ordering::SeqCst));
    assert!(matches!(
        result,
        Err(CatalogRequestError::Refused(Refusal::Restricted))
    ));
    assert_eq!(
        *peer.receipts.lock().unwrap(),
        vec![(String::new(), KEY.to_owned())],
        "an eligible challenge must not cause a Bearer send after restriction"
    );
}
#[tokio::test]
async fn checked_and_compatible_catalogs_preserve_healthy_negotiation() {
    for compatibility in [false, true] {
        let peer = Peer::new(None).await;
        let client = client();
        let response = if compatibility {
            get_catalog(&client, &peer.url, headers(), true, REQUEST_BUDGET)
                .await
                .unwrap()
        } else {
            get_catalog_checked(&client, &peer.url, headers(), true, REQUEST_BUDGET, &|| {
                Ok::<(), Refusal>(())
            })
            .await
            .unwrap()
        };
        assert_eq!(response.status(), reqwest::StatusCode::OK);
        assert_eq!(
            response.json::<serde_json::Value>().await.unwrap(),
            serde_json::json!({"data": [{"id": "fixture-model"}]})
        );
        assert_eq!(
            *peer.receipts.lock().unwrap(),
            vec![
                (String::new(), KEY.to_owned()),
                (format!("Bearer {KEY}"), String::new())
            ],
            "compatibility={compatibility}: exactly one auth header per attempt"
        );
    }
}
