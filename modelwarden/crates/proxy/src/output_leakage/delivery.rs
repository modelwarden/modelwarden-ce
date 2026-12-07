//! Bounded, request-independent audit/component delivery. One lazy worker
//! isolates synchronous local writes and retains admitted credentials.
use mw_core::{
    ComponentLogger,
    config::ModelWardenConfig,
    logging_runtime::{LoggingState, PreparedLogging},
    observability::{ErrorCategory, ErrorReport, ErrorSeverity, ErrorStore},
    types::AuditEvent,
};
use serde_json::{Value, json};
use std::{
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::sync::{Notify, mpsc};

const QUEUE_CAPACITY: usize = 128;

#[derive(Clone, Copy, Debug, Default)]
pub enum DeliveryStage {
    #[default]
    Idle,
    Audit,
    Component,
    RuntimeShutdown,
}

/// Finished means a delivery attempt reached its terminal result; individual
/// sink failures are independently reported to Errors, not counted as success.
#[derive(Clone, Copy, Debug, Default)]
pub struct DeliveryReceipt {
    pub active_stage: DeliveryStage,
    pub accepted: u64,
    pub finished: u64,
    pub rejected: u64,
    pub abandoned: u64,
    pub worker_stopped: bool,
}
impl DeliveryReceipt {
    pub fn pending(&self) -> u64 {
        self.accepted
            .saturating_sub(self.finished)
            .saturating_sub(self.abandoned)
    }
}

pub(crate) struct DeliveryJob {
    pub config: Arc<ModelWardenConfig>,
    pub logging: Arc<PreparedLogging>,
    pub audit: Option<AuditEvent>,
    pub kind: &'static str,
    pub data: Value,
}
impl DeliveryJob {
    async fn deliver(self, errors: &Arc<Mutex<ErrorStore>>, progress: &Progress) {
        #[cfg(test)]
        if let Some(gate) = progress.test_gate.get() {
            gate.entered.notify_one();
            gate.release.acquire().await.unwrap().forget();
        }
        if let Some(event) = self.audit {
            progress
                .receipt
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .active_stage = DeliveryStage::Audit;
            let _ = crate::audit_runtime::record_with_shared_error_sink(
                &self.config,
                &event,
                Some(errors),
                "output_leakage",
                &self.logging,
            )
            .await;
        }
        let logger = ComponentLogger::with_logging_state(LoggingState::new(
            self.logging.project_config(&self.config),
        ));
        logger.attach_error_store(errors);
        progress
            .receipt
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .active_stage = DeliveryStage::Component;
        logger.log_event_with_delivery(self.kind, &self.data).await;
    }
}

struct Progress {
    receipt: Mutex<DeliveryReceipt>,
    changed: Notify,
    cancelled: AtomicBool,
    cancel: Notify,
    #[cfg(test)]
    test_gate: std::sync::OnceLock<Arc<DeliveryTestGate>>,
}

#[cfg(test)]
pub(super) struct DeliveryTestGate {
    entered: Notify,
    release: tokio::sync::Semaphore,
}

#[cfg(test)]
impl DeliveryTestGate {
    pub(super) async fn entered(&self) {
        self.entered.notified().await;
    }

    pub(super) fn release(&self, jobs: usize) {
        self.release.add_permits(jobs);
    }
}

struct Admission {
    sender: Option<mpsc::Sender<DeliveryJob>>,
    closed: bool,
}
struct Inner {
    admission: Mutex<Admission>,
    progress: Arc<Progress>,
    errors: Arc<Mutex<ErrorStore>>,
    capacity: usize,
}

/// Embedders should call `shutdown` after draining their request handlers.
/// Dropping the last handle closes the queue; already accepted jobs retain
/// their own settings and continue until delivered or the process exits.
#[derive(Clone)]
pub struct LeakageDelivery(Arc<Inner>);

fn report(errors: &Mutex<ErrorStore>, code: &'static str, count: u64) {
    errors.lock().unwrap_or_else(|e| e.into_inner()).push(
        ErrorReport::new(
            ErrorCategory::InternalError,
            ErrorSeverity::Error,
            format!("Prompt leakage diagnostic delivery failed: {code}"),
            String::new(),
        )
        .with_fingerprint(format!("output_leakage.delivery:{code}"))
        .with_metadata(json!({"component":"output_leakage", "classification":code,
                "affected_jobs":count, "terminal":true})),
    );
}

impl LeakageDelivery {
    pub(crate) fn new(errors: Arc<Mutex<ErrorStore>>) -> Self {
        Self::with_capacity(errors, QUEUE_CAPACITY)
    }

    pub(super) fn with_capacity(errors: Arc<Mutex<ErrorStore>>, capacity: usize) -> Self {
        Self(Arc::new(Inner {
            admission: Mutex::new(Admission {
                sender: None,
                closed: false,
            }),
            progress: Arc::new(Progress {
                receipt: Mutex::new(DeliveryReceipt {
                    worker_stopped: true,
                    ..Default::default()
                }),
                changed: Notify::new(),
                cancelled: AtomicBool::new(false),
                cancel: Notify::new(),
                #[cfg(test)]
                test_gate: std::sync::OnceLock::new(),
            }),
            errors,
            capacity: capacity.max(1),
        }))
    }

    /// Test synchronization for the existing worker before it writes a job.
    #[cfg(test)]
    pub(super) fn gate_worker(&self) -> Arc<DeliveryTestGate> {
        Arc::clone(self.0.progress.test_gate.get_or_init(|| {
            Arc::new(DeliveryTestGate {
                entered: Notify::new(),
                release: tokio::sync::Semaphore::new(0),
            })
        }))
    }

    pub fn receipt(&self) -> DeliveryReceipt {
        *self
            .0
            .progress
            .receipt
            .lock()
            .unwrap_or_else(|e| e.into_inner())
    }

    pub(crate) fn submit(&self, job: DeliveryJob) -> bool {
        let mut admission = self.0.admission.lock().unwrap_or_else(|e| e.into_inner());
        let result = if admission.closed {
            Err("closed")
        } else {
            if admission.sender.is_none() {
                let (sender, receiver) = mpsc::channel(self.0.capacity);
                let progress = self.0.progress.clone();
                let errors = self.0.errors.clone();
                progress
                    .receipt
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .worker_stopped = false;
                match std::thread::Builder::new()
                    .name("leakage-delivery".into())
                    .spawn(move || {
                        worker(receiver, progress, errors);
                    }) {
                    Ok(_) => admission.sender = Some(sender),
                    Err(_) => {
                        admission.closed = true;
                        self.0
                            .progress
                            .receipt
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .worker_stopped = true;
                    }
                }
            }
            if let Some(sender) = admission.sender.as_ref() {
                let mut receipt = self
                    .0
                    .progress
                    .receipt
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                match sender.try_reserve() {
                    Ok(permit) => {
                        receipt.accepted += 1;
                        permit.send(job);
                        Ok(())
                    }
                    Err(mpsc::error::TrySendError::Full(_)) => Err("queue_full"),
                    Err(mpsc::error::TrySendError::Closed(_)) => Err("worker_unavailable"),
                }
            } else {
                Err("worker_unavailable")
            }
        };
        // ErrorStore callbacks must never execute while admission is locked.
        drop(admission);
        if let Err(code) = result {
            self.0
                .progress
                .receipt
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .rejected += 1;
            report(&self.0.errors, code, 1);
            false
        } else {
            true
        }
    }

    /// Wait for jobs accepted before this checkpoint. This does not close
    /// admission and does not equate terminal sink failures with delivery success.
    pub async fn flush(&self, timeout: Duration) -> DeliveryReceipt {
        let target = {
            let _admission = self.0.admission.lock().unwrap_or_else(|e| e.into_inner());
            self.receipt().accepted
        };
        self.wait(target, false, timeout).await;
        self.receipt()
    }

    /// Close admission and wait for a bounded drain. On expiry, request
    /// cancellation and report incomplete work before diagnostic persistence.
    /// Synchronous OS I/O cannot be forcibly cancelled; worker_stopped is exact.
    pub async fn shutdown(&self, timeout: Duration) -> DeliveryReceipt {
        {
            let mut admission = self.0.admission.lock().unwrap_or_else(|e| e.into_inner());
            admission.closed = true;
            admission.sender.take();
        }
        if !self.wait(0, true, timeout).await {
            let pending = self.receipt().pending();
            if !self.0.progress.cancelled.swap(true, Ordering::SeqCst) {
                self.0.progress.cancel.notify_waiters();
                report(&self.0.errors, "shutdown_incomplete", pending);
            }
        }
        self.receipt()
    }

    async fn wait(&self, target: u64, stopping: bool, timeout: Duration) -> bool {
        tokio::time::timeout(timeout, async {
            loop {
                let notified = self.0.progress.changed.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                let receipt = self.receipt();
                if receipt.worker_stopped || (!stopping && receipt.finished >= target) {
                    break;
                }
                notified.await;
            }
        })
        .await
        .is_ok()
    }
}

fn worker(
    mut receiver: mpsc::Receiver<DeliveryJob>,
    progress: Arc<Progress>,
    errors: Arc<Mutex<ErrorStore>>,
) {
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .max_blocking_threads(2)
            .build()
            .map_err(|_| ())?;
        runtime.block_on(async {
            loop {
                let cancelled = progress.cancel.notified();
                tokio::pin!(cancelled);
                cancelled.as_mut().enable();
                if progress.cancelled.load(Ordering::SeqCst) { break; }
                tokio::select! {
                    biased;
                    _ = &mut cancelled => break,
                    job = receiver.recv() => {
                        let Some(job) = job else { break; };
                        tokio::select! {
                            biased;
                            _ = &mut cancelled => break,
                            _ = job.deliver(&errors, &progress) => {
                                {
                                    let mut receipt = progress.receipt.lock().unwrap_or_else(|e| e.into_inner());
                                    receipt.finished += 1;
                                    receipt.active_stage = DeliveryStage::Idle;
                                }
                                progress.changed.notify_waiters();
                            }
                        }
                    }
                }
            }
        });
        // File tasks are finite in number. A stuck OS call must not turn the
        // worker's runtime destructor into an unbounded shutdown wait.
        {
            let mut receipt = progress.receipt.lock().unwrap_or_else(|e| e.into_inner());
            // Keep the stalled delivery stage visible after cancellation.
            if receipt.finished == receipt.accepted {
                receipt.active_stage = DeliveryStage::RuntimeShutdown;
            }
        }
        runtime.shutdown_timeout(Duration::from_millis(100));
        Ok::<(), ()>(())
    }));
    // Close the receiver before reading accepted so racing admission cannot
    // succeed after this final abandonment count is calculated.
    let abandoned = {
        let mut receipt = progress.receipt.lock().unwrap_or_else(|e| e.into_inner());
        receiver.close();
        receipt.abandoned = receipt.accepted.saturating_sub(receipt.finished);
        receipt.abandoned
    };
    if !matches!(outcome, Ok(Ok(()))) {
        report(&errors, "worker_failed", abandoned);
    }
    progress
        .receipt
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .worker_stopped = true;
    progress.changed.notify_waiters();
}
