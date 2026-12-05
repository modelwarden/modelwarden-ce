//! Catalog outcome and bounded auth negotiation against real HTTP receivers.
use super::*;
use axum::{body::Body, http::Response};
use std::collections::VecDeque;

const CATALOG: &str = r#"{"data":[{"id":"fixture-model","context_window":64000}]}"#;

#[derive(Clone)]
struct Reply {
    status: u16,
    headers: Vec<(&'static str, &'static str)>,
    body: &'static str,
}
impl Reply {
    fn new(status: u16) -> Self {
        Self {
            status,
            headers: Vec::new(),
            body: CATALOG,
        }
    }
    fn header(mut self, name: &'static str, value: &'static str) -> Self {
        self.headers.push((name, value));
        self
    }
}
#[derive(Clone, Default)]
struct Traffic {
    replies: Arc<Mutex<VecDeque<Reply>>>,
    requests: Arc<Mutex<Vec<(String, String, String)>>>,
    negotiate: Arc<AtomicBool>,
}
struct CatalogPeer {
    endpoint: String,
    traffic: Traffic,
    task: tokio::task::JoinHandle<()>,
}
impl Drop for CatalogPeer {
    fn drop(&mut self) {
        self.task.abort();
    }
}
impl CatalogPeer {
    async fn new(replies: Vec<Reply>) -> Self {
        async fn reply(
            State(traffic): State<Traffic>,
            OriginalUri(uri): OriginalUri,
            headers: HeaderMap,
        ) -> Response<Body> {
            let read = |name: &str| {
                headers
                    .get(name)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_owned()
            };
            traffic.requests.lock().unwrap().push((
                uri.to_string(),
                read("authorization"),
                read("x-api-key"),
            ));
            let mut next = {
                let mut replies = traffic.replies.lock().unwrap();
                if replies.len() > 1 {
                    replies.pop_front().unwrap()
                } else {
                    replies.front().unwrap().clone()
                }
            };
            if traffic.negotiate.load(Ordering::SeqCst) {
                next.status = if read("authorization") == format!("Bearer {KEY_A}") {
                    200
                } else {
                    401
                };
                next.headers = vec![("www-authenticate", "Bearer")];
            }
            let mut response = Response::builder()
                .status(next.status)
                .header("content-type", "application/json");
            for (name, value) in next.headers {
                response = response.header(name, value);
            }
            response.body(Body::from(next.body)).unwrap()
        }
        let traffic = Traffic {
            replies: Arc::new(Mutex::new(replies.into())),
            ..Default::default()
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        let app = Router::new().fallback(reply).with_state(traffic.clone());
        let task = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        Self {
            endpoint,
            traffic,
            task,
        }
    }
}
async fn discover(config: &ModelWardenConfig) -> NativeTestProjection {
    let catalogs = crate::dashboard_catalog::CatalogStore::default();
    let (_, projection) = native_probe(
        config,
        Arc::new(PreparedProviderCredentials::prepare(config).await.unwrap()),
        &discovery_http_client(),
        &mut DiscoveryScheduler::new(),
        &catalogs,
    )
    .await;
    projection
}

fn status(run: &NativeTestProjection) -> Value {
    serde_json::to_value(&run.snapshots["native"][0].observation_status).unwrap()
}

#[tokio::test]
async fn catalog_responses_distinguish_auth_blocked_unknown_and_failed() {
    let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let source = source(directory.path()).await;
    let mut cases = vec![
        (Reply::new(200), "known"),
        (
            Reply {
                body: r#"{"data":[]}"#,
                ..Reply::new(200)
            },
            "unknown",
        ),
        (
            Reply {
                body: "not-json",
                ..Reply::new(200)
            },
            "failed",
        ),
        (Reply::new(401), "auth_failed"),
        (Reply::new(403), "auth_failed"),
        (Reply::new(429), "failed"),
        (Reply::new(503), "failed"),
    ];
    for code in [200, 401, 403, 503] {
        cases.push((
            Reply::new(code).header("cf-mitigated", "challenge"),
            "blocked",
        ));
    }
    for (reply, expected) in cases {
        let peer = CatalogPeer::new(vec![reply]).await;
        let config = config(directory.path(), &peer.endpoint, &source);
        let run = discover(&config).await;
        assert_eq!(status(&run), expected);
        assert_eq!(run.limits.contains_key("native"), expected == "known");
        assert_eq!(peer.traffic.requests.lock().unwrap().len(), 1);
    }
}

#[tokio::test]
async fn blocked_catalog_revokes_warm_metadata_and_survives_backoff_until_recovery() {
    let catalogs = crate::dashboard_catalog::CatalogStore::default();
    let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let source = source(directory.path()).await;
    let peer = CatalogPeer::new(vec![
        Reply::new(200),
        Reply::new(200).header("cf-mitigated", "challenge"),
        Reply::new(503),
        Reply::new(200),
    ])
    .await;
    let config = config(directory.path(), &peer.endpoint, &source);
    let credentials = Arc::new(PreparedProviderCredentials::prepare(&config).await.unwrap());
    let now = Arc::new(Mutex::new(std::time::Instant::now()));
    let clock = now.clone();
    let mut scheduler = DiscoveryScheduler::with_clock(Arc::new(move || *clock.lock().unwrap()));
    let client = discovery_http_client();
    for (advance, expected, count) in [
        (0, "known", 1),
        (0, "blocked", 2),
        (0, "blocked", 2),
        (7200, "blocked", 3),
        (7200, "known", 4),
    ] {
        *now.lock().unwrap() += Duration::from_secs(advance);
        let (_, run) = native_probe(
            &config,
            credentials.clone(),
            &client,
            &mut scheduler,
            &catalogs,
        )
        .await;
        assert_eq!(status(&run), expected);
        assert_eq!(run.limits.contains_key("native"), expected == "known");
        assert_eq!(peer.traffic.requests.lock().unwrap().len(), count);
    }
}

#[tokio::test]
async fn bearer_negotiation_requires_format_default_and_explicit_same_endpoint_challenge() {
    let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let source = source(directory.path()).await;
    for (style, code, challenge, blocked, expected_count) in [
        (None, 401, "Bearer realm=\"models\"", false, 2),
        (Some("format_default"), 401, "bEaReR", false, 2),
        (Some("x_api_key"), 401, "Bearer", false, 1),
        (Some("none"), 401, "Bearer", false, 1),
        (Some("bearer"), 401, "Bearer", false, 1),
        (None, 401, "Basic realm=\"Bearer\"", false, 1),
        (None, 401, "Bearerish", false, 1),
        (None, 401, "", false, 1),
        (None, 403, "Bearer", false, 1),
        (None, 401, "Bearer", true, 1),
    ] {
        let mut first = Reply::new(code).header("www-authenticate", challenge);
        if blocked {
            first = first.header("cf-mitigated", "challenge");
        }
        let peer = CatalogPeer::new(vec![first, Reply::new(200)]).await;
        let mut config = config(directory.path(), &peer.endpoint, &source);
        let provider = &mut config.route.get_mut("native").unwrap()[0];
        provider.format = mw_core::types::ProviderFormat::Anthropic;
        provider.auth_style = style.map(|s| serde_json::from_value(json!(s)).unwrap());
        let run = discover(&config).await;
        let receipts = peer.traffic.requests.lock().unwrap();
        assert_eq!(
            receipts.len(),
            expected_count,
            "style={style:?} code={code} challenge={challenge} blocked={blocked}"
        );
        assert_eq!(
            status(&run),
            if blocked {
                "blocked"
            } else if expected_count == 2 {
                "known"
            } else {
                "auth_failed"
            }
        );
        if expected_count == 2 {
            assert_eq!(receipts[0], ("/v1/models".into(), "".into(), KEY_A.into()));
            assert_eq!(
                receipts[1],
                ("/v1/models".into(), format!("Bearer {KEY_A}"), "".into())
            );
        }
    }
}

#[tokio::test]
async fn bearer_negotiation_is_bounded_and_does_not_follow_redirects_or_invent_credentials() {
    let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let source = source(directory.path()).await;
    for second in [
        Reply::new(401).header("www-authenticate", "Bearer"),
        Reply::new(302).header("location", "/leak"),
        Reply::new(503),
        Reply {
            body: "not-json",
            ..Reply::new(200)
        },
    ] {
        let expected = if second.status == 401 {
            "auth_failed"
        } else {
            "failed"
        };
        let peer = CatalogPeer::new(vec![
            Reply::new(401).header("www-authenticate", "Bearer"),
            second,
        ])
        .await;
        let mut config = config(directory.path(), &peer.endpoint, &source);
        config.route.get_mut("native").unwrap()[0].format =
            mw_core::types::ProviderFormat::Anthropic;
        assert_eq!(status(&discover(&config).await), expected);
        let receipts = peer.traffic.requests.lock().unwrap();
        assert_eq!(receipts.len(), 2);
        assert!(receipts.iter().all(|(uri, _, _)| uri == "/v1/models"));
    }
    for keyless in [true, false] {
        let peer =
            CatalogPeer::new(vec![Reply::new(401).header("www-authenticate", "Bearer")]).await;
        let mut config = config(directory.path(), &peer.endpoint, &source);
        if keyless {
            let provider = &mut config.route.get_mut("native").unwrap()[0];
            provider.format = mw_core::types::ProviderFormat::Anthropic;
            provider.api_key_ref = None;
            provider.api_key.clear();
        }
        assert_eq!(status(&discover(&config).await), "auth_failed");
        assert_eq!(
            peer.traffic.requests.lock().unwrap().len(),
            1,
            "already-Bearer or keyless must not retry"
        );
    }
}

#[tokio::test]
async fn published_discovery_reports_catalog_outcomes_alongside_independent_declarations() {
    let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let source = source(directory.path()).await;
    for (reply, expected, declared) in [
        (Reply::new(401), "auth_failed", false),
        (
            Reply::new(403).header("cf-mitigated", "challenge"),
            "blocked",
            true,
        ),
        (
            Reply {
                body: r#"{"data":[]}"#,
                ..Reply::new(200)
            },
            "unknown",
            false,
        ),
        (Reply::new(503), "failed", false),
    ] {
        let peer = CatalogPeer::new(vec![reply]).await;
        let mut config = config(directory.path(), &peer.endpoint, &source);
        if declared {
            declare_context(&mut config, "native", 0);
        }
        config.proxy.persist_discovered_facts = false;
        let state = crate::server::config_write_state(
            Arc::new(tokio::sync::RwLock::new(config)),
            directory.path().join("config.json"),
        );
        let effective = state.config.read().await.clone();
        let (run, _) = native_probe(
            &effective,
            state.provider_credentials.snapshot(),
            &discovery_http_client(),
            &mut DiscoveryScheduler::new(),
            &state.dashboard_catalogs,
        )
        .await;
        crate::server::publish_discovery_run_if_current(
            &state.config,
            &state.provider_credentials,
            &state.discovery,
            &state.dashboard_catalogs,
            run,
            None,
        )
        .await;
        let published = native_published_view(
            &effective,
            &state.provider_credentials,
            &state.discovery,
            &state.dashboard_catalogs,
        );
        assert_eq!(status(&published), expected);
        if declared {
            assert_eq!(published.limits["native"].context, 32000);
        }

        let receipts = peer.traffic.requests.lock().unwrap();
        assert_eq!(receipts.len(), 1, "{expected}: {receipts:?}");
        assert!(receipts.iter().all(|(uri, auth, key)| uri == "/v1/models"
            && auth == &format!("Bearer {KEY_A}")
            && key.is_empty()));
    }
}

#[tokio::test]
async fn default_negotiation_cannot_supply_an_explicit_x_api_key_binding() {
    let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let source = source(directory.path()).await;
    let peer = CatalogPeer::new(vec![Reply::new(401)]).await;
    peer.traffic.negotiate.store(true, Ordering::SeqCst);
    let mut config = config(directory.path(), &peer.endpoint, &source);
    config.route.get_mut("native").unwrap()[0].format = mw_core::types::ProviderFormat::Anthropic;
    let mut strict = config.route["native"][0].clone();
    strict.auth_style = Some(mw_core::config::ProviderAuthStyle::XApiKey);
    config.route.insert("strict".into(), vec![strict]);
    let run = discover(&config).await;
    assert_eq!(status(&run), "known");
    assert_eq!(
        serde_json::to_value(&run.snapshots["strict"][0].observation_status).unwrap(),
        "auth_failed"
    );
    assert!(!run.limits.contains_key("strict"));
    assert_eq!(peer.traffic.requests.lock().unwrap().len(), 3);
}
