//! Independent HTTP receiver and lifecycle acceptance for the bounded worker.
use super::delivery::{DeliveryJob, LeakageDelivery};
use axum::{
    Json, Router,
    extract::State,
    http::{HeaderMap, StatusCode},
    routing::post,
};
use mw_core::{
    config::ModelWardenConfig, credentials::SecretReference, logging_runtime::PreparedLogging,
    observability::ErrorStore,
};
use serde_json::{Value, json};
use std::{
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::sync::{Notify, Semaphore};

struct Sink {
    rows: Mutex<Vec<(String, Value)>>,
    entered: Notify,
    release: Semaphore,
    fail: AtomicBool,
}
async fn receive(
    State(sink): State<Arc<Sink>>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> StatusCode {
    sink.rows
        .lock()
        .unwrap()
        .push((headers["authorization"].to_str().unwrap().into(), body));
    sink.entered.notify_one();
    sink.release.acquire().await.unwrap().forget();
    if sink.fail.load(Ordering::SeqCst) {
        StatusCode::BAD_GATEWAY
    } else {
        StatusCode::NO_CONTENT
    }
}
struct Fixture {
    config: Arc<ModelWardenConfig>,
    logging: Arc<PreparedLogging>,
    errors: Arc<Mutex<ErrorStore>>,
    delivery: LeakageDelivery,
    sink: Arc<Sink>,
    peer: tokio::task::JoinHandle<()>,
    /// Last field: dropped after the delivery state, so its writers cannot
    /// recreate the directory after it is removed.
    temp: tempfile::TempDir,
}
impl Drop for Fixture {
    fn drop(&mut self) {
        self.peer.abort();
    }
}
impl Fixture {
    async fn new(capacity: usize) -> Self {
        let temp = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let sink = Arc::new(Sink {
            rows: Mutex::new(Vec::new()),
            entered: Notify::new(),
            release: Semaphore::new(0),
            fail: AtomicBool::new(false),
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let app = Router::new()
            .route("/sink", post(receive))
            .with_state(sink.clone());
        let peer = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        let mut config = ModelWardenConfig::default_valid();
        config.audit.enabled = false;
        config.egress.allow_loopback = true;
        config.egress.allow_private_http = true;
        config.logging.folder = temp.path().join("logs").display().to_string();
        config.redact_keys.push("private_fixture".into());
        config.logging.drains = serde_json::from_value(json!([{"kind":"http", "name":"fixture",
            "endpoint":format!("http://{address}/sink"), "timeout_ms":30000}]))
        .unwrap();
        let secret = temp.path().join("drain-secret");
        mw_core::sensitive_file::write_sensitive_file_async(&secret, b"Bearer FIXTURE_A")
            .await
            .unwrap();
        config.logging.drains[0].credential_refs.headers.insert(
            "Authorization".into(),
            SecretReference::File { path: secret },
        );
        let logging = Arc::new(PreparedLogging::prepare_sync(&config));
        let errors = Arc::new(Mutex::new(ErrorStore::new()));
        let delivery = LeakageDelivery::with_capacity(errors.clone(), capacity);
        Self {
            temp,
            config: Arc::new(config),
            logging,
            errors,
            delivery,
            sink,
            peer,
        }
    }
    fn job(&self, id: usize) -> DeliveryJob {
        DeliveryJob {
            config: self.config.clone(),
            logging: self.logging.clone(),
            audit: None,
            kind: "output_leakage.detected",
            data: json!({"id":id,"private_fixture":"PRIVATE_PAYLOAD"}),
        }
    }
    async fn entered(&self) {
        tokio::time::timeout(Duration::from_secs(5), self.sink.entered.notified())
            .await
            .unwrap();
    }
    fn errors(&self) -> Value {
        serde_json::to_value(self.errors.lock().unwrap().all(0, 100)).unwrap()
    }
}

#[tokio::test]
async fn output_leakage_delivery_bounds_queue_and_reports_overflow_and_closed_admission() {
    let fixture = Fixture::new(1).await;
    assert!(fixture.delivery.submit(fixture.job(1)));
    fixture.entered().await;
    assert!(fixture.delivery.submit(fixture.job(2)));
    let started = Instant::now();
    assert!(!fixture.delivery.submit(fixture.job(3)));
    assert!(started.elapsed() < Duration::from_secs(1));
    let receipt = fixture.delivery.flush(Duration::from_millis(20)).await;
    assert_eq!(
        (
            receipt.accepted,
            receipt.finished,
            receipt.rejected,
            receipt.pending()
        ),
        (2, 0, 1, 2)
    );
    assert!(fixture.errors().to_string().contains("queue_full"));
    fixture.sink.release.add_permits(2);
    let receipt = fixture.delivery.shutdown(Duration::from_secs(5)).await;
    assert_eq!(
        (receipt.finished, receipt.abandoned, receipt.pending()),
        (2, 0, 0)
    );
    assert!(receipt.worker_stopped);
    let rows = fixture.sink.rows.lock().unwrap();
    assert_eq!(
        rows.iter()
            .map(|(_, v)| v["data"]["id"].as_u64().unwrap())
            .collect::<Vec<_>>(),
        [1, 2]
    );
    drop(rows);
    assert!(!fixture.delivery.submit(fixture.job(4)));
    assert!(fixture.errors().to_string().contains("closed"));
    assert_eq!(fixture.delivery.receipt().rejected, 2);
}

#[tokio::test]
async fn output_leakage_delivery_retains_credentials_redaction_and_cancelled_producer_work() {
    let fixture = Fixture::new(2).await;
    assert!(fixture.delivery.submit(fixture.job(1)));
    fixture.entered().await;
    let delivery = fixture.delivery.clone();
    let job = fixture.job(2);
    let (accepted, received) = tokio::sync::oneshot::channel();
    let producer = tokio::spawn(async move {
        assert!(delivery.submit(job));
        accepted.send(()).unwrap();
        std::future::pending::<()>().await;
    });
    received.await.unwrap();
    producer.abort();
    assert!(producer.await.unwrap_err().is_cancelled());
    mw_core::sensitive_file::write_sensitive_file_async(
        &fixture.temp.path().join("drain-secret"),
        b"Bearer FIXTURE_B",
    )
    .await
    .unwrap();
    let mut newer = (*fixture.config).clone();
    newer.logging.folder = fixture.temp.path().join("new-logs").display().to_string();
    let mut job = fixture.job(3);
    job.logging = Arc::new(PreparedLogging::prepare_sync(&newer));
    job.config = Arc::new(newer);
    assert!(fixture.delivery.submit(job));
    fixture.sink.release.add_permits(3);
    let receipt = fixture.delivery.shutdown(Duration::from_secs(5)).await;
    assert_eq!(
        (receipt.finished, receipt.abandoned, receipt.rejected),
        (3, 0, 0)
    );
    assert!(receipt.worker_stopped);
    let rows = fixture.sink.rows.lock().unwrap();
    assert_eq!(
        rows.iter()
            .map(|(header, _)| header.as_str())
            .collect::<Vec<_>>(),
        ["Bearer FIXTURE_A", "Bearer FIXTURE_A", "Bearer FIXTURE_B"]
    );
    assert!(
        !serde_json::to_string(&*rows)
            .unwrap()
            .contains("PRIVATE_PAYLOAD")
    );
    drop(rows);
    for (folder, ids) in [("logs", vec![1, 2]), ("new-logs", vec![3])] {
        let text = std::fs::read_dir(fixture.temp.path().join(folder))
            .unwrap()
            .map(|e| std::fs::read_to_string(e.unwrap().path()).unwrap())
            .collect::<String>();
        assert!(!text.contains("PRIVATE_PAYLOAD"));
        assert!(!text.contains("Bearer FIXTURE_"));
        let actual: Vec<u64> = text
            .lines()
            .map(|line| {
                serde_json::from_str::<Value>(line).unwrap()["data"]["id"]
                    .as_u64()
                    .unwrap()
            })
            .collect();
        assert_eq!(actual, ids);
    }
    assert_eq!(fixture.errors.lock().unwrap().len(), 0);
}

#[tokio::test]
async fn output_leakage_delivery_shutdown_deadline_cancels_active_and_queued_delivery() {
    let fixture = Fixture::new(1).await;
    assert!(fixture.delivery.submit(fixture.job(1)));
    fixture.entered().await;
    assert!(fixture.delivery.submit(fixture.job(2)));
    let started = Instant::now();
    fixture.delivery.shutdown(Duration::from_millis(30)).await;
    assert!(started.elapsed() < Duration::from_secs(1));
    let receipt = fixture.delivery.shutdown(Duration::from_secs(3)).await;
    assert!(receipt.worker_stopped, "{receipt:?}");
    assert_eq!(
        (receipt.finished, receipt.abandoned, receipt.pending()),
        (0, 2, 0)
    );
    assert_eq!(fixture.sink.rows.lock().unwrap().len(), 1);
    let errors = fixture.errors();
    assert_eq!(errors.as_array().unwrap().len(), 1);
    assert_eq!(
        errors[0]["metadata"]["classification"],
        "shutdown_incomplete"
    );
    assert_eq!(errors[0]["metadata"]["affected_jobs"], 2);
    fixture.sink.release.add_permits(2);
}

#[tokio::test]
async fn output_leakage_delivery_reports_actual_component_write_and_drain_failures() {
    let fixture = Fixture::new(1).await;
    fixture.sink.fail.store(true, Ordering::SeqCst);
    fixture.sink.release.add_permits(1);
    let occupied = fixture.temp.path().join("file-not-directory");
    std::fs::write(&occupied, "occupied").unwrap();
    let mut config = (*fixture.config).clone();
    config.logging.folder = occupied.display().to_string();
    let mut job = fixture.job(1);
    job.config = Arc::new(config);
    assert!(fixture.delivery.submit(job));
    let receipt = fixture.delivery.shutdown(Duration::from_secs(5)).await;
    assert!(receipt.worker_stopped);
    assert_eq!((receipt.finished, receipt.abandoned), (1, 0));
    let errors = fixture.errors();
    assert!(
        errors.to_string().contains("component.persistence.failed"),
        "{errors}"
    );
    assert!(errors.to_string().contains("log_drain"), "{errors}");
    assert!(
        errors
            .as_array()
            .unwrap()
            .iter()
            .all(|e| e["severity"] == "Error")
    );
    assert!(!errors.to_string().contains("FIXTURE_A"));
    assert!(!errors.to_string().contains("PRIVATE_PAYLOAD"));
}
