//! Gated fake judge (plan §7.0): every evaluation announces itself on
//! `arrivals` and waits for one `release` permit, so a test controls exactly
//! how many judge calls are in flight. `respond_500` makes the judge fail
//! (no verdict), like a provider error.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use async_trait::async_trait;
use mw_core::types::{JudgeAction, JudgeVerdict, RiskLevel};
use tokio::sync::{Semaphore, mpsc};

use crate::judge::{JudgeEngineOutcome, JudgeEvaluator, JudgeRequest};

struct GatedJudgeState {
    in_flight: AtomicU32,
    high_water: AtomicU32,
    arrivals: mpsc::UnboundedSender<String>,
    release: Semaphore,
    respond_500: AtomicBool,
}

/// The judge stage handed to a pipeline (`SafetyPipeline::with_stages`).
#[derive(Clone)]
pub(crate) struct GatedJudge {
    state: Arc<GatedJudgeState>,
}

/// The test's side of the gate.
pub(crate) struct GatedJudgeControl {
    state: Arc<GatedJudgeState>,
    arrivals: mpsc::UnboundedReceiver<String>,
}

pub(crate) fn gated_judge() -> (GatedJudge, GatedJudgeControl) {
    let (sender, arrivals) = mpsc::unbounded_channel();
    let state = Arc::new(GatedJudgeState {
        in_flight: AtomicU32::new(0),
        high_water: AtomicU32::new(0),
        arrivals: sender,
        release: Semaphore::new(0),
        respond_500: AtomicBool::new(false),
    });
    (
        GatedJudge {
            state: Arc::clone(&state),
        },
        GatedJudgeControl { state, arrivals },
    )
}

impl GatedJudgeControl {
    /// The call id of the next judge call to arrive.
    pub(crate) async fn arrival(&mut self) -> String {
        self.arrivals.recv().await.expect("judge stage dropped")
    }

    /// Whether a judge call arrived that the test has not taken yet.
    pub(crate) fn has_unseen_arrival(&mut self) -> bool {
        !self.arrivals.is_empty()
    }

    /// Let `count` held (or future) judge calls answer.
    pub(crate) fn release(&self, count: usize) {
        self.state.release.add_permits(count);
    }

    pub(crate) fn in_flight(&self) -> u32 {
        self.state.in_flight.load(Ordering::SeqCst)
    }

    pub(crate) fn high_water(&self) -> u32 {
        self.state.high_water.load(Ordering::SeqCst)
    }

    pub(crate) fn respond_500(&self, failing: bool) {
        self.state.respond_500.store(failing, Ordering::SeqCst);
    }
}

/// Decrements `in_flight` also when the evaluation is cancelled.
struct InFlight<'a>(&'a AtomicU32);

impl Drop for InFlight<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

#[async_trait]
impl JudgeEvaluator for GatedJudge {
    async fn evaluate(&self, request: &JudgeRequest<'_>) -> JudgeEngineOutcome {
        let state = &self.state;
        let now = state.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
        let _in_flight = InFlight(&state.in_flight);
        state.high_water.fetch_max(now, Ordering::SeqCst);
        let _ = state.arrivals.send(request.tool_call.call_id.clone());
        state
            .release
            .acquire()
            .await
            .expect("the gate is never closed")
            .forget();
        let verdict = (!state.respond_500.load(Ordering::SeqCst)).then(|| JudgeVerdict {
            action: JudgeAction::Allow,
            confidence: 0.99,
            risk_level: RiskLevel::Low,
            reasoning: "gated judge allow".into(),
            concerns: Vec::new(),
            suggestions: Vec::new(),
            tier: "test".into(),
            judge_model: Some("gated-judge".into()),
            verdict_floors: Default::default(),
        });
        JudgeEngineOutcome {
            verdict,
            salvage_source: None,
        }
    }
}
