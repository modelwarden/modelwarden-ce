//! Bound the actual worker and observe the local component log.
use super::delivery::{DeliveryJob, DeliveryTestGate, LeakageDelivery};
use mw_core::{
    config::ModelWardenConfig, logging_runtime::PreparedLogging, observability::ErrorStore,
};
use serde_json::{Value, json};
use std::{
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

struct Fixture {
    config: Arc<ModelWardenConfig>,
    logging: Arc<PreparedLogging>,
    errors: Arc<Mutex<ErrorStore>>,
    delivery: LeakageDelivery,
    gate: Arc<DeliveryTestGate>,
    // The disposable directory lives as long as its worker and log settings.
    temp: tempfile::TempDir,
}

impl Fixture {
    fn new(capacity: usize) -> Self {
        let temp = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let mut config = ModelWardenConfig::default_valid();
        config.audit.enabled = false;
        config.logging.folder = temp.path().join("logs").display().to_string();
        config.redact_keys.push("private_fixture".into());
        let logging = Arc::new(PreparedLogging::prepare_sync(&config));
        let errors = Arc::new(Mutex::new(ErrorStore::new()));
        let delivery = LeakageDelivery::with_capacity(errors.clone(), capacity);
        let gate = delivery.gate_worker();
        Self {
            config: Arc::new(config),
            logging,
            errors,
            delivery,
            gate,
            temp,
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
        tokio::time::timeout(Duration::from_secs(5), self.gate.entered())
            .await
            .unwrap();
    }
    fn errors(&self) -> Value {
        serde_json::to_value(self.errors.lock().unwrap().all(0, 100)).unwrap()
    }

    fn logged_jobs(&self, directory: &str) -> Vec<u64> {
        let path = self.temp.path().join(directory);
        if !path.exists() {
            return Vec::new();
        }
        let mut files = std::fs::read_dir(path)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|path| path.extension().is_some_and(|ext| ext == "jsonl"))
            .collect::<Vec<_>>();
        files.sort();
        let text = files
            .iter()
            .map(|file| std::fs::read_to_string(file).unwrap())
            .collect::<String>();
        assert!(!text.contains("PRIVATE_PAYLOAD"));
        text.lines()
            .map(|line| {
                let row: Value = serde_json::from_str(line).unwrap();
                assert_eq!(row["event"], "output_leakage.detected");
                row["data"]["id"].as_u64().unwrap()
            })
            .collect()
    }
}

#[tokio::test]
async fn output_leakage_delivery_bounds_queue_and_reports_overflow_and_closed_admission() {
    let fixture = Fixture::new(1);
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
    fixture.gate.release(2);
    let receipt = fixture.delivery.shutdown(Duration::from_secs(5)).await;
    assert_eq!(
        (receipt.finished, receipt.abandoned, receipt.pending()),
        (2, 0, 0)
    );
    assert!(receipt.worker_stopped);
    assert_eq!(fixture.logged_jobs("logs"), [1, 2]);
    assert!(!fixture.delivery.submit(fixture.job(4)));
    assert!(fixture.errors().to_string().contains("closed"));
    assert_eq!(fixture.delivery.receipt().rejected, 2);
}

#[tokio::test]
async fn output_leakage_delivery_retains_admitted_logging_and_cancelled_producer_work() {
    let fixture = Fixture::new(2);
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
    let mut newer = (*fixture.config).clone();
    newer.logging.folder = fixture.temp.path().join("new-logs").display().to_string();
    let mut job = fixture.job(3);
    job.logging = Arc::new(PreparedLogging::prepare_sync(&newer));
    job.config = Arc::new(newer);
    assert!(fixture.delivery.submit(job));
    fixture.gate.release(3);
    let receipt = fixture.delivery.shutdown(Duration::from_secs(5)).await;
    assert_eq!(
        (receipt.finished, receipt.abandoned, receipt.rejected),
        (3, 0, 0)
    );
    assert!(receipt.worker_stopped);
    assert_eq!(fixture.logged_jobs("logs"), [1, 2]);
    assert_eq!(fixture.logged_jobs("new-logs"), [3]);
    assert_eq!(fixture.errors.lock().unwrap().len(), 0);
}

#[tokio::test]
async fn output_leakage_delivery_shutdown_deadline_cancels_active_and_queued_delivery() {
    let fixture = Fixture::new(1);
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
    assert!(fixture.logged_jobs("logs").is_empty());
    let errors = fixture.errors();
    assert_eq!(errors.as_array().unwrap().len(), 1);
    assert_eq!(
        errors[0]["metadata"]["classification"],
        "shutdown_incomplete"
    );
    assert_eq!(errors[0]["metadata"]["affected_jobs"], 2);
    fixture.gate.release(2);
}

#[tokio::test]
async fn output_leakage_delivery_reports_actual_component_write_failure() {
    let fixture = Fixture::new(1);
    fixture.gate.release(1);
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
    assert!(
        errors
            .as_array()
            .unwrap()
            .iter()
            .all(|e| e["severity"] == "Error")
    );
    assert_eq!(std::fs::read_to_string(&occupied).unwrap(), "occupied");
    assert!(!errors.to_string().contains("PRIVATE_PAYLOAD"));
}
