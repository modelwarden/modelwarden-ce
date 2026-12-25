//! I052 transport diagnostics: a peer that closes before response headers must
//! not expose its URL through any client or dashboard diagnostic projection.

use std::{
    fs,
    sync::{
        Arc as SharedArc,
        atomic::{AtomicUsize as CallCounter, Ordering as AtomicOrdering},
    },
    time::Duration,
};

use super::*;
use tokio::{io::AsyncReadExt, net::TcpListener, sync::oneshot, task::JoinHandle};

const TRANSPORT_HOST_MARKER: &str = "i052-transport-private.invalid";
const TRANSPORT_TAIL_MARKER: &str = "i052-transport-tail-after-apostrophe";
const TRANSPORT_FIRST_PROVIDER: &str = "i052-transport-first";
const TRANSPORT_SECOND_PROVIDER: &str = "i052-transport-second";
const TRANSPORT_TERMINAL_PROVIDER: &str = "i052-transport-terminal-first";
const TRANSPORT_CONFIGURED_MODEL: &str = "upstream-model";
const TRANSPORT_TERMINAL_ROUTE: &str = "i052-transport-terminal";
const TRANSPORT_RECOVERED_ROUTE: &str = "i052-transport-recovered";

struct PreHeaderClosePeer {
    endpoint: String,
    calls: SharedArc<CallCounter>,
    stop: Option<oneshot::Sender<()>>,
    task: JoinHandle<()>,
}

impl PreHeaderClosePeer {
    async fn shutdown(mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        let _ = self.task.await;
    }
}

async fn spawn_preheader_close_peer() -> PreHeaderClosePeer {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let calls = SharedArc::new(CallCounter::new(0));
    let accept_calls = calls.clone();
    let (stop, mut stop_rx) = oneshot::channel();
    let task = tokio::spawn(async move {
        loop {
            tokio::select! {
                biased;
                _ = &mut stop_rx => break,
                accepted = listener.accept() => {
                    let Ok((mut socket, _peer)) = accepted else { break };
                    accept_calls.fetch_add(1, AtomicOrdering::SeqCst);
                    tokio::spawn(async move {
                        // One received request chunk proves the connection reached
                        // this owned peer. Dropping immediately closes it before any
                        // HTTP response headers exist.
                        let mut request = [0_u8; 8192];
                        let _ = tokio::time::timeout(
                            Duration::from_secs(5),
                            socket.read(&mut request),
                        )
                        .await;
                    });
                }
            }
        }
    });
    let endpoint = format!("http://{addr}/{TRANSPORT_HOST_MARKER}'/{TRANSPORT_TAIL_MARKER}");
    PreHeaderClosePeer {
        endpoint,
        calls,
        stop: Some(stop),
        task,
    }
}

fn endpoint_origin(endpoint: &str) -> String {
    endpoint.split('/').take(3).collect::<Vec<_>>().join("/")
}

fn assert_no_transport_echo(text: &str, endpoint: &str, context: &str) {
    let origin = endpoint_origin(endpoint);
    for needle in [
        endpoint,
        origin.as_str(),
        TRANSPORT_HOST_MARKER,
        TRANSPORT_TAIL_MARKER,
    ] {
        assert!(
            !text.contains(needle),
            "{context} exposed transport endpoint marker {needle:?}: {text}"
        );
    }
}

fn transport_request(path: &'static str, model: &str, stream: bool) -> FailureRequest<'static> {
    let mut request = i052_context_request(path, model, stream);
    request
        .body
        .as_object_mut()
        .expect("transport request fixture must be an object")
        .insert("stream".into(), json!(stream));
    request
}

fn assert_transport_failure_envelope(path: &str, probe: &Probe, endpoint: &str, context: &str) {
    assert_eq!(
        probe.status,
        StatusCode::SERVICE_UNAVAILABLE,
        "{context} must return 503 via {path}: {}",
        probe.body
    );
    assert_eq!(
        probe.content_type.as_deref(),
        Some("application/json"),
        "{context} must return JSON via {path}: {}",
        probe.body
    );
    assert!(
        probe.retry_after.is_some(),
        "{context} must retain Retry-After via {path}: {}",
        probe.body
    );
    assert!(
        probe.retry_after_ms.is_none(),
        "{context} must not emit retry-after-ms via {path}: {}",
        probe.body
    );
    let parsed: Value = serde_json::from_str(&probe.body).expect("transport failure must be JSON");
    let message = parsed["error"]["message"].as_str().unwrap_or_default();
    assert!(
        message.contains("All providers failed"),
        "{context} must identify terminal provider failure via {path}: {}",
        probe.body
    );
    if path == "/v1/messages" {
        assert_eq!(parsed["type"], "error");
        assert_eq!(parsed["error"]["type"], "overloaded_error");
    } else {
        assert_eq!(parsed["error"]["type"], "server_error");
        assert_eq!(parsed["error"]["code"], "provider_unavailable");
    }
    assert_no_transport_echo(&probe.body, endpoint, &format!("client body via {path}"));
}

fn persisted_failover_text(log_dir: &str) -> String {
    let mut contents = Vec::new();
    for entry in fs::read_dir(log_dir).expect("fresh failover log directory must be readable") {
        let entry = entry.expect("failover log directory entry");
        let name = entry.file_name();
        if name.to_string_lossy().starts_with("failovers-") {
            contents
                .push(fs::read_to_string(entry.path()).expect("failover JSONL must be readable"));
        }
    }
    assert!(
        !contents.is_empty(),
        "request must persist at least one failover JSONL file in {log_dir}"
    );
    contents.join("\n")
}

async fn assert_log_search_scrubbed(proxy_url: &str, log_dir: &str, endpoint: &str, context: &str) {
    // Removed dashboard log-search endpoint stays absent in headless mode;
    // verify the persisted JSONL log files on disk directly.
    let response = client()
        .get(format!("{proxy_url}/admin/api/v1/logs?limit=100"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND, "{context}");
    let mut found_log = false;
    for entry in fs::read_dir(log_dir).expect("log directory must be readable") {
        let entry = entry.expect("log directory entry");
        if entry.path().extension().and_then(|ext| ext.to_str()) == Some("jsonl") {
            let text = fs::read_to_string(entry.path()).expect("JSONL log must be readable");
            if !text.trim().is_empty() {
                found_log = true;
                assert_no_transport_echo(&text, endpoint, context);
            }
        }
    }
    assert!(
        found_log,
        "{context} must persist at least one scrubbed JSONL diagnostic file in {log_dir}"
    );
}

async fn assert_failed_transport_projections(
    proxy_url: &str,
    route_name: &str,
    endpoint: &str,
    log_dir: &str,
) {
    let groups = error_groups(proxy_url).await;
    let warning = groups.iter().find(|group| {
        group["severity"] == "Warning" && group["metadata"]["provider"] == TRANSPORT_FIRST_PROVIDER
    });
    assert!(
        warning.is_some(),
        "a failed transport attempt must remain a Warning with provider identity: {groups:?}"
    );
    let terminal = groups.iter().find(|group| {
        group["severity"] == "Error"
            && group["metadata"]["terminal"].as_bool() == Some(true)
            && group["metadata"]["model"] == route_name
    });
    assert!(
        terminal.is_some(),
        "an exhausted route must retain one terminal Error with route identity: {groups:?}"
    );
    for group in &groups {
        assert_no_transport_echo(&group.to_string(), endpoint, "Errors projection");
    }

    let records = failover_records(proxy_url).await;
    let route_records: Vec<&Value> = records
        .iter()
        .filter(|record| record["route_model"] == route_name)
        .collect();
    assert_eq!(
        route_records.len(),
        1,
        "one exhausted provider must have one in-memory failover record: {records:?}"
    );
    let record = route_records[0];
    assert_eq!(record["binding_name"], TRANSPORT_FIRST_PROVIDER);
    assert_eq!(record["binding_model"], TRANSPORT_CONFIGURED_MODEL);
    assert_eq!(record["outcome"], "transport");
    assert_no_transport_echo(
        &record.to_string(),
        endpoint,
        "in-memory failover projection",
    );

    let persisted = persisted_failover_text(log_dir);
    assert_no_transport_echo(&persisted, endpoint, "persisted failover JSONL");
    assert_log_search_scrubbed(proxy_url, log_dir, endpoint, "persisted diagnostic logs").await;
}

#[tokio::test]
async fn i052_transport_preheader_failure_is_safe_across_all_protocols_and_stream_modes() {
    for format in I052_CONTEXT_FORMATS {
        for stream in [false, true] {
            let route_name = format!(
                "i052-transport-failure-{}-{}-{}",
                std::process::id(),
                format.name,
                stream
            );
            let peer = spawn_preheader_close_peer().await;
            let endpoint = peer.endpoint.clone();
            let mut config = build_config(
                &route_name,
                single_provider_route(TRANSPORT_FIRST_PROVIDER),
                &[(
                    TRANSPORT_FIRST_PROVIDER,
                    endpoint.as_str(),
                    format.provider_format,
                )],
            );
            config = fresh_i052_audit_dir(config, &route_name);
            config.logging.folder = config.audit.log_dir.clone();
            config.upstream_retry.max_passes = 1;
            let log_dir = config.audit.log_dir.clone();
            let proxy_url = spawn_proxy(config).await;
            let request = transport_request(format.direct_path, &route_name, stream);
            let probe = Probe::capture(post_failure(&proxy_url, &request).await).await;
            assert_transport_failure_envelope(
                format.direct_path,
                &probe,
                &endpoint,
                &format!("{} stream={stream}", format.name),
            );
            // Wave 10 (R26-M-1) blocks transparent stale-transport replay of
            // unkeyed non-idempotent POST requests in `forward.rs`, so the peer
            // receives 1 original + 2 reqwest protocol-NACK retries = 3.
            assert_eq!(
                peer.calls.load(AtomicOrdering::SeqCst),
                3,
                "pre-header peer must receive the original {} request plus reqwest's two protocol-NACK retries (no unkeyed POST replay in forward)",
                format.name
            );
            assert_failed_transport_projections(&proxy_url, &route_name, &endpoint, &log_dir).await;
            peer.shutdown().await;
        }
    }
}

#[tokio::test]
#[ignore = "opt-in headed transport diagnostics browser fixture"]
async fn i052_transport_browser_fixture() {
    let manifest = std::path::PathBuf::from(
        std::env::var_os("MW_I052_TRANSPORT_MANIFEST")
            .expect("explicit transport fixture manifest path is required"),
    );
    let shutdown = manifest.with_extension("stop");
    assert!(!manifest.exists() && !shutdown.exists());

    let fixture_temp = mw_core::sensitive_file::private_test_tempdir()
        .expect("create isolated transport fixture TempDir");
    let audit_dir = fixture_temp.path().join("audit");
    mw_core::sensitive_file::create_private_directory(&audit_dir)
        .expect("create isolated transport audit directory");

    let terminal_peer = spawn_preheader_close_peer().await;
    let terminal_endpoint = terminal_peer.endpoint.clone();
    let recovered_first_peer = spawn_preheader_close_peer().await;
    let recovered_first_endpoint = recovered_first_peer.endpoint.clone();
    let (second_endpoint, second_calls) = spawn_counting_upstream(UpstreamBehavior {
        status: StatusCode::OK,
        raw_body: Some(I052_CONTEXT_FORMATS[0].healthy_body),
    })
    .await;
    let mut config = build_config(
        TRANSPORT_TERMINAL_ROUTE,
        single_provider_route(TRANSPORT_TERMINAL_PROVIDER),
        &[
            (
                TRANSPORT_TERMINAL_PROVIDER,
                terminal_endpoint.as_str(),
                "openai",
            ),
            (
                TRANSPORT_FIRST_PROVIDER,
                recovered_first_endpoint.as_str(),
                "openai",
            ),
            (
                TRANSPORT_SECOND_PROVIDER,
                second_endpoint.as_str(),
                "openai",
            ),
        ],
    );
    config.route.insert(
        TRANSPORT_RECOVERED_ROUTE.to_string(),
        serde_json::from_value(json!([
            {"provider_ref": TRANSPORT_FIRST_PROVIDER, "priority": 1},
            {"provider_ref": TRANSPORT_SECOND_PROVIDER, "priority": 2}
        ]))
        .expect("recovered browser route fixture"),
    );
    config.audit.log_dir = audit_dir.to_string_lossy().into_owned();
    // Keep dashboard LogSearch inside this disposable fixture. The default
    // component-log folder may contain retained developer proxy data.
    config.logging.folder = config.audit.log_dir.clone();
    config.upstream_retry.enabled = false;
    let proxy_url = spawn_proxy(config).await;

    let private_canaries = vec![
        terminal_endpoint.clone(),
        endpoint_origin(&terminal_endpoint),
        recovered_first_endpoint.clone(),
        endpoint_origin(&recovered_first_endpoint),
        TRANSPORT_HOST_MARKER.to_string(),
        TRANSPORT_TAIL_MARKER.to_string(),
    ];
    std::fs::write(
        &manifest,
        serde_json::to_vec_pretty(&json!({
            "base_url": proxy_url,
            "terminal_route": TRANSPORT_TERMINAL_ROUTE,
            "recovered_route": TRANSPORT_RECOVERED_ROUTE,
            "terminal_provider": TRANSPORT_TERMINAL_PROVIDER,
            "first_provider": TRANSPORT_FIRST_PROVIDER,
            "private_canaries": private_canaries,
            "shutdown": shutdown,
            "log_dir": audit_dir,
            "synthetic": true,
            "external_network": false,
        }))
        .expect("serialize transport browser manifest"),
    )
    .expect("write transport browser manifest");

    tokio::time::timeout(Duration::from_secs(180), async {
        while !shutdown.exists() {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("transport browser fixture shutdown marker timeout");

    assert_eq!(
        peer_calls(&terminal_peer),
        3,
        "terminal provider must receive the original request plus reqwest's two protocol-NACK retries"
    );
    assert_eq!(
        peer_calls(&recovered_first_peer),
        3,
        "recovered first provider must receive the original request plus reqwest's two protocol-NACK retries"
    );
    assert_eq!(
        second_calls.load(AtomicOrdering::SeqCst),
        1,
        "recovered browser request must reach the healthy OpenAI peer once"
    );

    let groups = error_groups(&proxy_url).await;
    let warnings: Vec<&Value> = groups
        .iter()
        .filter(|group| group["severity"] == "Warning")
        .collect();
    assert_eq!(
        warnings.len(),
        2,
        "combined browser traffic warning groups: {groups:?}"
    );
    for provider in [TRANSPORT_TERMINAL_PROVIDER, TRANSPORT_FIRST_PROVIDER] {
        let provider_warnings: Vec<&Value> = warnings
            .iter()
            .copied()
            .filter(|group| group["metadata"]["provider"] == provider)
            .collect();
        assert_eq!(
            provider_warnings.len(),
            1,
            "one attempt Warning group expected for {provider}: {groups:?}"
        );
        assert_eq!(provider_warnings[0]["count"], 1);
    }
    let terminal_errors: Vec<&Value> = groups
        .iter()
        .filter(|group| {
            group["severity"] == "Error" && group["metadata"]["model"] == TRANSPORT_TERMINAL_ROUTE
        })
        .collect();
    assert_eq!(
        terminal_errors.len(),
        1,
        "terminal browser request must create one terminal Error: {groups:?}"
    );
    assert_eq!(terminal_errors[0]["count"], 1);
    assert!(
        groups.iter().all(|group| {
            group["severity"] != "Error" || group["metadata"]["model"] == TRANSPORT_TERMINAL_ROUTE
        }),
        "recovered browser request must not create an operational Error: {groups:?}"
    );
    for group in &groups {
        for endpoint in [&terminal_endpoint, &recovered_first_endpoint] {
            assert_no_transport_echo(
                &group.to_string(),
                endpoint,
                "transport browser Errors projection",
            );
        }
    }

    let records = failover_records(&proxy_url).await;
    let terminal_records: Vec<&Value> = records
        .iter()
        .filter(|record| record["route_model"] == TRANSPORT_TERMINAL_ROUTE)
        .collect();
    assert!(
        terminal_records.is_empty(),
        "single-provider retry-disabled terminal route must not add a failover row: {records:?}"
    );
    let recovered_records: Vec<&Value> = records
        .iter()
        .filter(|record| record["route_model"] == TRANSPORT_RECOVERED_ROUTE)
        .collect();
    assert_eq!(
        recovered_records.len(),
        2,
        "recovered browser route must record failed and served bindings: {records:?}"
    );
    assert!(recovered_records.iter().any(|record| {
        record["binding_name"] == TRANSPORT_FIRST_PROVIDER
            && record["outcome"] == "transport"
            && record["followed_by"] == "retried"
            && record["binding_model"] == TRANSPORT_CONFIGURED_MODEL
    }));
    assert!(recovered_records.iter().any(|record| {
        record["binding_name"] == TRANSPORT_SECOND_PROVIDER
            && record["outcome"]["upstream"]["status"] == 200
            && record["followed_by"] == "served"
    }));
    for record in &records {
        for endpoint in [&terminal_endpoint, &recovered_first_endpoint] {
            assert_no_transport_echo(
                &record.to_string(),
                endpoint,
                "transport browser failover projection",
            );
        }
    }
    let persisted = persisted_failover_text(audit_dir.to_str().expect("UTF-8 audit path"));
    for endpoint in [&terminal_endpoint, &recovered_first_endpoint] {
        assert_no_transport_echo(&persisted, endpoint, "transport browser persisted failover");
        assert_log_search_scrubbed(
            &proxy_url,
            audit_dir.to_str().expect("UTF-8 audit path"),
            endpoint,
            "transport browser LogSearch",
        )
        .await;
    }
    terminal_peer.shutdown().await;
    recovered_first_peer.shutdown().await;
}

fn peer_calls(peer: &PreHeaderClosePeer) -> usize {
    peer.calls.load(AtomicOrdering::SeqCst)
}
