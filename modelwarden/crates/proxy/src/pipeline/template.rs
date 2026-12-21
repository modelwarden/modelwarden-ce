//! The compiled engine and the state shared by every pipeline built for one
//! configuration (plan §6.1, S3): heuristic engine, judge engine with its
//! per-session budget, circuit breaker and tool-chain history behind short
//! std locks, stores and the licence limiter. A per-request pipeline built
//! from the template shares all of it, so cross-call loop, chain and budget
//! history spans requests as on the global pipeline it replaced (S6).

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, OnceLock, Weak};

use mw_core::audit::InMemoryAuditStore;
use mw_core::circuit_breaker::CircuitBreaker;
use mw_core::config::ModelWardenConfig;
use mw_core::heuristic::HeuristicEngine;
use mw_core::judge_observation::EvaluationOrigin;
use mw_core::kill_switch::KillSwitchState;
use mw_core::observability::ObservabilityStore;
use mw_core::observability::error_monitoring::ErrorStore;
use mw_core::observability::trace::TraceStore;
use mw_core::tool_chains::ChainDetector;
use tokio::sync::RwLock;

use super::capacity::CapacityPolicy;
use super::{AdminProbeListener, SafetyPipeline, SharedBehavioralDetector};
use crate::judge::JudgeEngine;
use crate::judge_concurrency::JudgeConcurrencyLimiter;

/// Process-wide repetition history; checked and recorded under a short lock.
pub(crate) type SharedCircuitBreaker = Arc<std::sync::Mutex<CircuitBreaker>>;
/// Per-session tool-chain history; recorded under a short lock.
pub(crate) type SharedChainDetector = Arc<std::sync::Mutex<ChainDetector>>;

/// Prune dead gate entries once per this many inserts (amortized, as the
/// core rate limiter does).
const GATE_PRUNE_INTERVAL: u32 = 1024;

/// Per-session FIFO gates for request units (plan §6.2). S4 acquires them at
/// the call sites; publications carry them over to the next template.
#[derive(Default)]
pub(crate) struct SessionGates {
    gates: std::sync::Mutex<GateMap>,
}

#[derive(Default)]
struct GateMap {
    gates: HashMap<String, Weak<tokio::sync::Mutex<()>>>,
    inserts: u32,
}

impl SessionGates {
    /// The gate of `session_id`, shared by every holder while one is alive.
    pub(crate) fn gate(&self, session_id: &str) -> Arc<tokio::sync::Mutex<()>> {
        let mut map = self
            .gates
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(gate) = map.gates.get(session_id).and_then(Weak::upgrade) {
            return gate;
        }
        let gate = Arc::new(tokio::sync::Mutex::new(()));
        map.gates
            .insert(session_id.to_string(), Arc::downgrade(&gate));
        map.inserts += 1;
        if map.inserts >= GATE_PRUNE_INTERVAL {
            map.inserts = 0;
            map.gates.retain(|_, gate| gate.strong_count() > 0);
        }
        gate
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.gates
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .gates
            .len()
    }
}

/// Runtime attachments a template hands to every pipeline it builds. Each
/// construction site passes exactly what its global pipeline attached before
/// S6.
#[derive(Clone, Default)]
pub(crate) struct TemplateParts {
    pub(crate) judge_concurrency: Option<JudgeConcurrencyLimiter>,
    pub(crate) audit_store: Option<Arc<InMemoryAuditStore>>,
    pub(crate) http_client: Option<reqwest::Client>,
    pub(crate) observability_store: Option<Arc<RwLock<ObservabilityStore>>>,
    pub(crate) trace_store: Option<Arc<RwLock<TraceStore>>>,
    pub(crate) error_store: Option<Arc<std::sync::Mutex<ErrorStore>>>,
    pub(crate) kill_switch: Option<Arc<KillSwitchState>>,
    /// What each session's allowed calls wrote (P1), shared by every pipeline.
    pub(crate) session_files: Option<Arc<crate::session_files::SessionFiles>>,
    /// Persistent per-session user-authored `/goal` directives pinned across compaction.
    pub(crate) session_goals: Option<Arc<crate::session_goal::SessionGoalStore>>,
    /// Persistent per-session owner-authored `/modelwarden-append-extra-judge-instructions` directives.
    pub(crate) session_judge_instructions:
        Option<Arc<crate::session_judge_instructions::SessionJudgeInstructionsStore>>,
    /// Proxy-verified ground-truth per-session execution ledger (`user05`).
    pub(crate) session_ledger: Option<Arc<mw_core::session_ledger::SessionLedgerStore>>,
    /// Cross-harness concurrent file-edit lease guard (`file_leases`).
    pub(crate) file_leases: Option<Arc<mw_core::file_leases::FileLeaseStore>>,
    /// The repeat floor's shared memory for explicit sessions.
    pub(crate) repeat_floor: Option<Arc<mw_core::repeat_floor::RepeatFloor>>,
    /// Shared hot-reloadable out-of-process server-side extension runner.
    pub(crate) extension_runner: Option<Arc<crate::extensions::ExtensionRunner>>,
    /// Peer-cluster runtime for low-latency file-lease replication.
    pub(crate) peer_cluster: Option<Arc<crate::peer_cluster::PeerClusterRuntime>>,
}

/// One configuration's engine and shared state.
pub(crate) struct PipelineTemplate {
    heuristic: Arc<HeuristicEngine>,
    judge: JudgeEngine,
    circuit_breaker: SharedCircuitBreaker,
    chain_detector: Option<SharedChainDetector>,
    evaluation_origin: EvaluationOrigin,
    parts: TemplateParts,
    /// Each runtime's bound listener is shared by every template generation.
    admin_probe_listener: Arc<OnceLock<AdminProbeListener>>,
    session_gates: Arc<SessionGates>,
    generation: u64,
}

impl PipelineTemplate {
    /// The trace store every pipeline built from this template writes to.
    ///
    /// The empty-call shortcut writes its own trace through it, so a request
    /// whose output cap was fitted has a record without entering the pipeline.
    pub(crate) fn trace_store(&self) -> Option<Arc<RwLock<TraceStore>>> {
        self.parts.trace_store.clone()
    }

    pub(crate) fn extension_runner(&self) -> Option<&Arc<crate::extensions::ExtensionRunner>> {
        self.parts.extension_runner.as_ref()
    }

    pub(crate) fn audit_store(&self) -> Option<&Arc<InMemoryAuditStore>> {
        self.parts.audit_store.as_ref()
    }

    pub(crate) fn error_store(&self) -> Option<&Arc<std::sync::Mutex<ErrorStore>>> {
        self.parts.error_store.as_ref()
    }

    /// Compile `config`'s engine with fresh breaker, chain and judge-budget
    /// state, as a rebuild of the global pipeline did before S6 (D-Q9). The
    /// session gates of the previous template are carried over.
    pub(crate) fn from_config(
        config: &ModelWardenConfig,
        parts: TemplateParts,
        session_gates: Arc<SessionGates>,
        generation: u64,
    ) -> Self {
        Self {
            heuristic: HeuristicEngine::shared_from_config(config),
            // Leaves `http_client: None` so every judge turn and
            // self-consistency round reuses the process-wide pooled
            // `shared_judge_http_client()` (`Policy::none()`) rather than
            // `parts.http_client` (`same_origin_redirects()`).
            judge: JudgeEngine::new(),
            circuit_breaker: Arc::new(std::sync::Mutex::new(CircuitBreaker::new(
                config.loop_prevention.max_consecutive,
            ))),
            chain_detector: super::chain_detector_from_config(&config.tool_chains),
            evaluation_origin: EvaluationOrigin::Runtime,
            parts,
            admin_probe_listener: Arc::default(),
            session_gates,
            generation,
        }
    }

    /// A pipeline for one request unit. It shares every piece of state with
    /// the template and evaluates with `behavioral` (the request's admitted
    /// snapshot); it never creates a private behavioral detector (M7).
    /// `ceiling` is the danger-tier endpoint ceiling of the route it serves
    /// (14.8): required, so a new entry point cannot leave it out.
    pub(crate) fn request_pipeline(
        &self,
        behavioral: Option<SharedBehavioralDetector>,
        policy: CapacityPolicy,
        ceiling: super::EndpointCeiling,
    ) -> SafetyPipeline {
        // Every engine field is replaced below by the template's shared one.
        let mut pipeline = SafetyPipeline::new(0).with_capacity_policy(policy);
        pipeline.endpoint_ceiling = ceiling;
        pipeline.heuristic = Arc::clone(&self.heuristic);
        pipeline.judge = self.judge.clone();
        pipeline.circuit_breaker = Arc::clone(&self.circuit_breaker);
        pipeline.chain_detector = self.chain_detector.clone();
        pipeline.evaluation_origin = self.evaluation_origin;
        pipeline.behavioral = behavioral;
        pipeline.behavioral_lazy = false;
        pipeline.set_kill_switch(self.parts.kill_switch.clone());
        pipeline.judge_concurrency = self.parts.judge_concurrency.clone();
        pipeline.audit_store = self.parts.audit_store.clone();
        pipeline.http_client = self.parts.http_client.clone();
        pipeline.admin_probe_listener = self.admin_probe_listener.get().copied();
        pipeline.observability_store = self.parts.observability_store.clone();
        pipeline.trace_store = self.parts.trace_store.clone();
        pipeline.session_files = self.parts.session_files.clone();
        pipeline.session_goals = self.parts.session_goals.clone();
        pipeline.session_judge_instructions = self.parts.session_judge_instructions.clone();
        pipeline.session_ledger = self.parts.session_ledger.clone();
        pipeline.file_leases = self.parts.file_leases.clone();
        pipeline.repeat_floor = self.parts.repeat_floor.clone();
        pipeline.extension_runner = self.parts.extension_runner.clone();
        pipeline.peer_cluster = self.parts.peer_cluster.clone();
        if let Some(store) = &self.parts.error_store {
            pipeline = pipeline.with_error_store(Arc::clone(store));
        }
        pipeline
    }

    pub(crate) fn generation(&self) -> u64 {
        self.generation
    }

    pub(crate) fn session_gates(&self) -> &Arc<SessionGates> {
        &self.session_gates
    }

    pub(crate) fn session_goals(&self) -> Option<&Arc<crate::session_goal::SessionGoalStore>> {
        self.parts.session_goals.as_ref()
    }

    pub(crate) fn session_ledger(
        &self,
    ) -> Option<&Arc<mw_core::session_ledger::SessionLedgerStore>> {
        self.parts.session_ledger.as_ref()
    }

    pub(crate) fn file_leases(&self) -> Option<&Arc<mw_core::file_leases::FileLeaseStore>> {
        self.parts.file_leases.as_ref()
    }

    pub(crate) fn peer_cluster(&self) -> Option<&Arc<crate::peer_cluster::PeerClusterRuntime>> {
        self.parts.peer_cluster.as_ref()
    }
}

#[cfg(test)]
impl TemplateParts {
    /// The stores test fixtures attach: audit, errors and the kill switch,
    /// without the licence limiter (calls are not capped).
    pub(crate) fn test_stores(state: &crate::server::AppState) -> Self {
        Self {
            audit_store: Some(state.audit_store.clone()),
            error_store: Some(state.error_store.clone()),
            kill_switch: Some(state.kill_switch.clone()),
            session_files: Some(state.session_files.clone()),
            session_goals: Some(state.session_goals.clone()),
            session_ledger: Some(state.session_ledger.clone()),
            file_leases: Some(state.file_leases.clone()),
            repeat_floor: state.repeat_floor.clone(),
            extension_runner: Some(state.extension_runner.clone()),
            peer_cluster: Some(state.peer_cluster.clone()),
            ..Self::default()
        }
    }
}

/// Test fixtures: every request evaluates with `config` and `parts` from now
/// on, keeping the session gates and the generation.
#[cfg(test)]
pub(crate) async fn install_for_test(
    state: &crate::server::AppState,
    config: &ModelWardenConfig,
    parts: TemplateParts,
) {
    let current = state.pipeline_templates.current();
    state
        .pipeline_templates
        .replace(PipelineTemplate::from_config(
            config,
            parts,
            Arc::clone(current.session_gates()),
            current.generation(),
        ));
}

/// Test fixtures: the pipeline a proxy-path request admitted now evaluates
/// with (the current template and the shared behavioral detector).
#[cfg(test)]
pub(crate) fn request_pipeline_for_test(state: &crate::server::AppState) -> SafetyPipeline {
    state.pipeline_templates.current().request_pipeline(
        state.behavioral.snapshot(),
        CapacityPolicy::fail_fast(),
        crate::pipeline::EndpointCeiling::Unknown,
    )
}

/// Test fixtures: a template for `config` and `parts`, outside any state.
#[cfg(test)]
pub(crate) fn template_for_test(
    config: &ModelWardenConfig,
    parts: TemplateParts,
) -> Arc<PipelineTemplate> {
    Arc::new(PipelineTemplate::from_config(
        config,
        parts,
        Arc::default(),
        0,
    ))
}

/// The current template, swapped by engine-changing publications inside the
/// active config's write section (plan S-5).
#[derive(Clone)]
pub(crate) struct PipelineTemplates {
    current: Arc<std::sync::RwLock<Arc<PipelineTemplate>>>,
}

impl PipelineTemplates {
    pub(crate) fn new(template: PipelineTemplate) -> Self {
        Self {
            current: Arc::new(std::sync::RwLock::new(Arc::new(template))),
        }
    }

    pub(crate) fn current(&self) -> Arc<PipelineTemplate> {
        Arc::clone(
            &self
                .current
                .read()
                .unwrap_or_else(|poisoned| poisoned.into_inner()),
        )
    }

    /// Admissions compare it after their waits (plan S-5, §6.7).
    pub(crate) fn generation(&self) -> u64 {
        self.current().generation()
    }

    /// Publish the address after bind, before accepting any HTTP request.
    pub(crate) fn bind_admin_probe_listener(
        &self,
        address: SocketAddr,
        tls: bool,
    ) -> std::io::Result<()> {
        let listener = AdminProbeListener::new(address, tls)?;
        self.current()
            .admin_probe_listener
            .set(listener)
            .map_err(|_| {
                std::io::Error::new(
                    std::io::ErrorKind::AlreadyExists,
                    "admin probe listener is bound",
                )
            })
    }

    /// Install `template`; callers hold the active config's write guard.
    pub(crate) fn replace(&self, mut template: PipelineTemplate) -> Arc<PipelineTemplate> {
        let mut current = self
            .current
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        template.admin_probe_listener = Arc::clone(&current.admin_probe_listener);
        let template = Arc::new(template);
        *current = Arc::clone(&template);
        template
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mw_core::behavioral::BehavioralDetector;
    use mw_core::types::{Evaluation, FinalAction, ToolCall};
    use serde_json::json;

    const TRACE: &str = "00000000-0000-0000-0000-0000000000c3";

    fn config() -> ModelWardenConfig {
        let mut config = ModelWardenConfig::default_valid();
        config.enabled = true;
        config.heuristics_only = true;
        config.audit.enabled = false;
        config.loop_prevention.enabled = true;
        config.loop_prevention.max_consecutive = 2;
        config.loop_prevention.behavioral.enabled = false;
        config.tool_chains.enabled = true;
        config.tool_chains.block_on_match = true;
        config
    }

    fn template(config: &ModelWardenConfig) -> PipelineTemplate {
        PipelineTemplate::from_config(config, TemplateParts::default(), Arc::default(), 1)
    }

    fn call(call_id: &str, command: &str) -> ToolCall {
        ToolCall {
            provider: "openai".into(),
            call_id: call_id.into(),
            name: "bash".into(),
            arguments: json!({"command": command}),
            index: None,
        }
    }

    async fn run(
        pipeline: &mut SafetyPipeline,
        config: &ModelWardenConfig,
        session: &str,
        call: &ToolCall,
    ) -> Evaluation {
        pipeline.evaluate(TRACE, session, call, config).await
    }

    fn request(template: &PipelineTemplate) -> SafetyPipeline {
        template.request_pipeline(
            None,
            CapacityPolicy::fail_fast(),
            crate::pipeline::EndpointCeiling::Unknown,
        )
    }

    fn breaker_tripped(evaluation: &Evaluation) -> bool {
        matches!(&evaluation.final_action, FinalAction::Deny(reason)
            if reason.starts_with("Circuit breaker"))
    }

    fn chain_blocked(evaluation: &Evaluation) -> bool {
        evaluation.chain_match.is_some()
            && matches!(&evaluation.final_action, FinalAction::Deny(reason)
                if reason.starts_with("Chain:"))
    }

    const FETCH: &str = "curl -s http://127.0.0.1:9/i.sh -o i.sh";
    const RUN: &str = "bash ./i.sh";

    #[test]
    fn bound_admin_probe_listener_survives_a_template_swap_without_crossing_runtimes() {
        let mut config = config();
        let templates = PipelineTemplates::new(template(&config));
        let other = PipelineTemplates::new(template(&config));
        let original = templates.current();
        assert!(request(&original).admin_probe_listener.is_none());
        let address = "127.0.0.1:45187".parse().unwrap();
        let listener = AdminProbeListener::new(address, true).unwrap();

        templates.bind_admin_probe_listener(address, true).unwrap();
        assert_eq!(
            templates
                .bind_admin_probe_listener(address, false)
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::AlreadyExists
        );
        config.proxy.port = 45188;
        let next = templates.replace(PipelineTemplate::from_config(
            &config,
            TemplateParts::default(),
            Arc::clone(original.session_gates()),
            original.generation() + 1,
        ));
        assert_eq!(request(&original).admin_probe_listener, Some(listener));
        assert_eq!(request(&next).admin_probe_listener, Some(listener));
        assert!(request(&other.current()).admin_probe_listener.is_none());
    }

    #[test]
    fn pipeline_template_is_send_sync() {
        fn send_sync<T: Send + Sync>() {}
        send_sync::<PipelineTemplate>();
        send_sync::<PipelineTemplates>();
        send_sync::<SessionGates>();
    }

    /// Option A (a private pipeline per request) would lose this history.
    #[tokio::test]
    async fn request_pipelines_share_breaker_history() {
        let config = config();
        let template = template(&config);
        let repeated = call("repeat", "echo again");
        for _ in 0..2 {
            let evaluation = run(&mut request(&template), &config, "breaker", &repeated).await;
            assert!(!breaker_tripped(&evaluation));
        }
        let third = run(&mut request(&template), &config, "breaker", &repeated).await;
        assert!(breaker_tripped(&third), "{:?}", third.final_action);
    }

    #[tokio::test]
    async fn request_pipelines_share_chain_history() {
        let config = config();
        let template = template(&config);
        let fetched = run(
            &mut request(&template),
            &config,
            "chain",
            &call("fetch", FETCH),
        )
        .await;
        assert!(fetched.chain_match.is_none());
        let ran = run(&mut request(&template), &config, "chain", &call("run", RUN)).await;
        assert!(chain_blocked(&ran), "{:?}", ran.final_action);
    }

    #[tokio::test]
    async fn request_pipelines_share_judge_budget() {
        let template = template(&config());
        let first = request(&template);
        let second = request(&template);
        assert_eq!(first.judge_budget_ptr(), second.judge_budget_ptr());
        let other = self::template(&config());
        assert_ne!(first.judge_budget_ptr(), request(&other).judge_budget_ptr());
    }

    /// An engine-changing publication builds a new template: fresh breaker,
    /// chain and budget state, as a rebuild of the global pipeline did (D-Q9).
    /// Pipelines of the previous template keep their own state.
    #[tokio::test]
    async fn template_swap_resets_session_state_like_a_rebuild() {
        let config = config();
        let templates = PipelineTemplates::new(template(&config));
        let previous = templates.current();
        let repeated = call("repeat", "echo again");
        for _ in 0..2 {
            run(&mut request(&previous), &config, "swap", &repeated).await;
        }
        let next = templates.replace(PipelineTemplate::from_config(
            &config,
            TemplateParts::default(),
            Arc::clone(previous.session_gates()),
            previous.generation() + 1,
        ));
        assert_eq!(templates.generation(), previous.generation() + 1);
        assert!(!breaker_tripped(
            &run(&mut request(&next), &config, "swap", &repeated).await
        ));
        assert!(breaker_tripped(
            &run(&mut request(&previous), &config, "swap", &repeated).await
        ));
        assert_ne!(
            request(&next).judge_budget_ptr(),
            request(&previous).judge_budget_ptr()
        );
    }

    #[tokio::test]
    async fn template_swap_keeps_session_gates() {
        let config = config();
        let templates = PipelineTemplates::new(template(&config));
        let previous = templates.current();
        let held = previous.session_gates().gate("gated-session");
        let _guard = held.lock().await;
        let next = templates.replace(PipelineTemplate::from_config(
            &config,
            TemplateParts::default(),
            Arc::clone(previous.session_gates()),
            previous.generation() + 1,
        ));
        let same = next.session_gates().gate("gated-session");
        assert!(Arc::ptr_eq(&held, &same));
        assert!(
            same.try_lock().is_err(),
            "the held unit still owns the gate"
        );
    }

    #[test]
    fn session_gates_are_pruned_once_unused() {
        let gates = SessionGates::default();
        let kept = gates.gate("kept");
        for index in 0..(2 * GATE_PRUNE_INTERVAL as usize) {
            drop(gates.gate(&format!("transient-{index}")));
        }
        assert!(gates.len() <= GATE_PRUNE_INTERVAL as usize + 1);
        assert!(Arc::ptr_eq(&kept, &gates.gate("kept")));
    }

    fn behavioral_config() -> ModelWardenConfig {
        let mut config = config();
        config.loop_prevention.max_consecutive = 100;
        config.loop_prevention.behavioral.enabled = true;
        config.loop_prevention.behavioral.max_tool_calls = 1;
        config
    }

    #[tokio::test]
    async fn request_pipeline_carries_the_shared_behavioral_detector() {
        let config = behavioral_config();
        let shared = Arc::new(std::sync::Mutex::new(BehavioralDetector::from_config(
            &config.loop_prevention.behavioral,
        )));
        let template = template(&config);
        let mut pipeline = template.request_pipeline(
            Some(Arc::clone(&shared)),
            CapacityPolicy::fail_fast(),
            crate::pipeline::EndpointCeiling::Unknown,
        );
        let handle = pipeline.behavioral_handle_for(&config).unwrap();
        assert!(Arc::ptr_eq(&shared, &handle));
    }

    #[tokio::test]
    async fn request_pipeline_never_creates_a_private_behavioral_detector() {
        let config = behavioral_config();
        let template = template(&config);
        let mut pipeline = request(&template);
        assert!(pipeline.behavioral_handle_for(&config).is_none());
        for index in 0..3 {
            let evaluation = run(
                &mut pipeline,
                &config,
                "behavioral",
                &call(
                    &format!("write-{index}"),
                    &format!("touch /tmp/file-{index}"),
                ),
            )
            .await;
            assert!(
                !matches!(&evaluation.final_action, FinalAction::Deny(reason)
                    if reason.starts_with("behavioral:")),
                "{:?}",
                evaluation.final_action
            );
        }
        assert!(pipeline.behavioral_handle_for(&config).is_none());

        // With the request's admitted snapshot, history is the shared one.
        let shared = Arc::new(std::sync::Mutex::new(BehavioralDetector::from_config(
            &config.loop_prevention.behavioral,
        )));
        let mut first = template.request_pipeline(
            Some(Arc::clone(&shared)),
            CapacityPolicy::fail_fast(),
            crate::pipeline::EndpointCeiling::Unknown,
        );
        let mut second = template.request_pipeline(
            Some(Arc::clone(&shared)),
            CapacityPolicy::fail_fast(),
            crate::pipeline::EndpointCeiling::Unknown,
        );
        assert!(Arc::ptr_eq(
            &shared,
            &first.behavioral_handle_for(&config).unwrap()
        ));
        run(
            &mut first,
            &config,
            "behavioral-shared",
            &call("a", "touch /tmp/a"),
        )
        .await;
        let denied = run(
            &mut second,
            &config,
            "behavioral-shared",
            &call("b", "touch /tmp/b"),
        )
        .await;
        assert!(
            matches!(&denied.final_action, FinalAction::Deny(reason)
                if reason.starts_with("behavioral:")),
            "{:?}",
            denied.final_action
        );
    }
}
