use std::time::Instant;

use mw_core::observability::trace::{SpanStatus, TraceSpan, TraceStage};
use uuid::Uuid;

#[derive(Debug, Clone)]
pub(crate) struct MeasuredStage {
    pub(crate) stage: TraceStage,
    pub(crate) started_at: i64,
    pub(crate) duration_ms: u64,
    pub(crate) status: SpanStatus,
}

impl MeasuredStage {
    pub(crate) fn start(stage: TraceStage) -> StageTimer {
        StageTimer {
            stage,
            started_at: mw_core::observability::trace::current_unix_ms(),
            started: Instant::now(),
        }
    }

    pub(crate) fn into_span(self, trace_id: Uuid, parent_span_id: Option<Uuid>) -> TraceSpan {
        TraceSpan {
            span_id: Uuid::new_v4(),
            trace_id,
            parent_span_id,
            stage: self.stage,
            started_at: self.started_at,
            duration_ms: self.duration_ms,
            status: self.status,
        }
    }

    pub(crate) fn end_at(&self) -> i64 {
        self.started_at
            .saturating_add(self.duration_ms.min(i64::MAX as u64) as i64)
    }
}

pub(crate) struct StageTimer {
    stage: TraceStage,
    started_at: i64,
    started: Instant,
}

impl StageTimer {
    pub(crate) fn finish(self, status: SpanStatus) -> MeasuredStage {
        MeasuredStage {
            stage: self.stage,
            started_at: self.started_at,
            duration_ms: self.started.elapsed().as_millis().min(u64::MAX as u128) as u64,
            status,
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct TimedEvaluation {
    pub(crate) evaluation: mw_core::types::Evaluation,
    pub(crate) stages: Vec<MeasuredStage>,
}

/// Request-owned decisions that have reached their final safety action. Audit
/// stages appear only after the audit operation actually finishes.
#[derive(Default)]
pub(crate) struct CancellationProgress {
    pub(crate) decisions: Vec<TimedEvaluation>,
    pub(crate) allocation_failed: bool,
}

pub(crate) type SharedCancellationProgress = std::sync::Arc<std::sync::Mutex<CancellationProgress>>;
