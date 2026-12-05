/// Terminal request state used by safety/token-usage finalization.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StreamStatus {
    Success,
    Error,
    Blocked,
    Skipped,
}

#[derive(Debug, Clone)]
pub(crate) struct TimedEvaluation {
    pub(crate) evaluation: mw_core::types::Evaluation,
}

#[derive(Default)]
pub(crate) struct CancellationProgress {
    pub(crate) decisions: Vec<TimedEvaluation>,
    pub(crate) allocation_failed: bool,
}

pub(crate) type SharedCancellationProgress = std::sync::Arc<std::sync::Mutex<CancellationProgress>>;
