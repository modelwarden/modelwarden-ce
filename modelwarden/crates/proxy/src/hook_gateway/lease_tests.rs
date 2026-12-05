//! Deterministic observations of actual hook admission waits.
//! Compiled only as a cfg(test) child of hook_gateway. Bridge controls require
//! the existing proxy test-helpers feature; observations do not grant authority.
#[cfg(feature = "test-helpers")]
use super::*;
#[cfg(feature = "test-helpers")]
use std::pin::Pin;
use std::{
    future::{Future, poll_fn},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
        mpsc,
    },
    time::Duration,
};
use tokio::sync::{mpsc as async_mpsc, oneshot};

const HANG: Duration = Duration::from_secs(5);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Wait {
    ConfigWriter,
    ConfigRead,
    AllocationCapture,
    AllocationEvaluation,
    SessionGate,
    KillSwitch,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Setup {
    BeforeAttempt,
    CaptureReleased,
    SessionAcquired,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Boundary {
    BeforeTrackerPrepare,
    TrackerPrepared,
    AdmissionFinishedBeforeTrackerDrop,
}
enum Event {
    Setup(usize, Setup, oneshot::Sender<()>),
    Pending(usize, Wait),
    #[allow(dead_code)]
    Boundary(Boundary, mpsc::SyncSender<()>),
}
#[cfg(feature = "test-helpers")]
use std::sync::Mutex;
#[cfg(feature = "test-helpers")]
type DropAction = Box<dyn FnOnce() + Send + Sync>;
struct Observer {
    events: async_mpsc::UnboundedSender<Event>,
    failed: AtomicBool,
    pipeline_entries: AtomicUsize,
    #[cfg(feature = "test-helpers")]
    drop_action: Mutex<Option<DropAction>>,
    #[cfg(feature = "test-helpers")]
    attached: AtomicBool,
    #[cfg(feature = "test-helpers")]
    unwind_after_prepare: AtomicBool,
}
tokio::task_local! { static OBSERVER: Arc<Observer>; }

fn observer() -> Option<Arc<Observer>> {
    OBSERVER.try_with(Arc::clone).ok()
}

pub(super) async fn wait<F: Future>(attempt: usize, kind: Wait, future: F) -> F::Output {
    // A pinned ORIGINAL future is polled exactly once per outer poll. An event
    // is emitted only after its actual Pending; its return is never changed.
    let mut future = std::pin::pin!(future);
    let mut reported = false;
    poll_fn(|cx| {
        let result = future.as_mut().poll(cx);
        if result.is_pending() && !reported {
            reported = true;
            if let Some(observer) = observer() {
                let _ = observer.events.send(Event::Pending(attempt, kind));
            }
        }
        result
    })
    .await
}
pub(super) async fn setup(attempt: usize, point: Setup) {
    let Some(observer) = observer() else {
        return;
    };
    let (resume, resumed) = oneshot::channel();
    if observer
        .events
        .send(Event::Setup(attempt, point, resume))
        .is_ok()
        && !matches!(tokio::time::timeout(HANG, resumed).await, Ok(Ok(())))
    {
        observer.failed.store(true, Ordering::SeqCst);
    }
}
pub(super) fn boundary(point: Boundary) {
    let Some(observer) = observer() else {
        return;
    };
    let (resume, resumed) = mpsc::sync_channel(1);
    if observer.events.send(Event::Boundary(point, resume)).is_ok()
        && resumed.recv_timeout(HANG).is_err()
    {
        observer.failed.store(true, Ordering::SeqCst);
    }
}
pub(super) fn tracker_prepared(prepared: &mut mw_core::session_tracker::PreparedSessionUpdate<'_>) {
    #[cfg(feature = "test-helpers")]
    if let Some(observer) = observer() {
        let action = observer
            .drop_action
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .take();
        if let Some(action) = action {
            let attached = prepared.observe_state_drop_for_test(action);
            observer.attached.store(attached, Ordering::SeqCst);
        }
    }
    #[cfg(not(feature = "test-helpers"))]
    let _ = prepared;
    boundary(Boundary::TrackerPrepared);
    #[cfg(feature = "test-helpers")]
    if observer().is_some_and(|o| o.unwind_after_prepare.load(Ordering::SeqCst)) {
        // Deliberate unwind control, before admission, never from a destructor.
        panic!("FREE_HOOK_LEASE_PREPARED_UNWIND");
    }
}
pub(super) fn pipeline_entered() {
    if let Some(o) = observer() {
        o.pipeline_entries.fetch_add(1, Ordering::SeqCst);
    }
}
fn channel() -> (Arc<Observer>, async_mpsc::UnboundedReceiver<Event>) {
    let (events, receiver) = async_mpsc::unbounded_channel();
    (
        Arc::new(Observer {
            events,
            failed: AtomicBool::new(false),
            pipeline_entries: AtomicUsize::new(0),
            #[cfg(feature = "test-helpers")]
            drop_action: Mutex::new(None),
            #[cfg(feature = "test-helpers")]
            attached: AtomicBool::new(false),
            #[cfg(feature = "test-helpers")]
            unwind_after_prepare: AtomicBool::new(false),
        }),
        receiver,
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lease_observer_actual_pending_and_closed_controller_cleanup() {
    // The observer's default-feature control uses a real Tokio lock, and
    // proves closed controller handling independently of Core bridge features.
    let lock = Arc::new(tokio::sync::Mutex::new(()));
    let held = lock.clone().lock_owned().await;
    let (observation, mut events) = channel();
    let observed = observation.clone();
    let task = tokio::spawn(OBSERVER.scope(observed, async move {
        setup(1, Setup::BeforeAttempt).await;
        let guard = wait(1, Wait::ConfigWriter, lock.lock_owned()).await;
        drop(guard);
        boundary(Boundary::BeforeTrackerPrepare);
    }));
    match tokio::time::timeout(HANG, events.recv())
        .await
        .unwrap()
        .unwrap()
    {
        Event::Setup(1, Setup::BeforeAttempt, resume) => {
            let _ = resume.send(());
        }
        _ => panic!("wrong setup observation"),
    }
    assert!(matches!(
        tokio::time::timeout(HANG, events.recv()).await.unwrap(),
        Some(Event::Pending(1, Wait::ConfigWriter))
    ));
    drop(events); // all later checkpoints see controller closure
    drop(held);
    tokio::time::timeout(HANG, task).await.unwrap().unwrap();
    assert!(!observation.failed.load(Ordering::SeqCst));
    OBSERVER.sync_scope(observation.clone(), pipeline_entered);
    assert_eq!(observation.pipeline_entries.load(Ordering::SeqCst), 1);
}

#[cfg(feature = "test-helpers")]
mod controls {
    use super::*;
    use crate::pipeline::template::PipelineTemplate;
    use axum::{
        Json, Router,
        body::{Body, to_bytes},
        extract::State,
        http::{Request, StatusCode, header},
        routing::{get, post},
    };
    use mw_core::{
        config::{JudgeReviewPolicy, ModelWardenConfig},
        session_tracker::SessionOutcome,
    };
    use serde_json::{Value, json};
    use std::task::{Context, Poll};
    use tokio::sync::RwLock;
    use tower::ServiceExt;

    const KEY: &str = "free-hook-lease-local-client";
    const JUDGE_KEY: &str = "free-hook-lease-local-judge";
    const JUDGED: &str = "free-hook-lease-judged";
    const DENIED: &str = "free-hook-lease-denied";
    const NAMES: &[&str] = &[
        "lease_t1_cancel_on_each_real_wait_and_attempt",
        "lease_t1_healthy_pending_and_three_attempt_bound",
        "lease_t2_entered_allow_audit_precedes_tracker_publication",
        "lease_t3_tracker_drop_order_commit_and_unwind",
        "lease_t3_shard_contention_leaves_the_config_writer_available",
        "lease_t6_real_free_slot_cancel_and_entered_transport",
        "lease_t6_non_judged_request_completes_during_a_live_slot",
    ];

    // Private fixture directories outlive every task in the owned runtime.
    #[derive(Default)]
    struct FixtureDirectories {
        directories: Mutex<Vec<tempfile::TempDir>>,
    }
    impl FixtureDirectories {
        fn retain_new(&self) -> std::path::PathBuf {
            let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
            let path = directory.path().to_path_buf();
            self.directories
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .push(directory);
            path
        }
    }
    fn run_owned<F, Fut>(control: F)
    where
        F: FnOnce(Arc<FixtureDirectories>) -> Fut,
        Fut: Future<Output = ()>,
    {
        // Declaration order also protects setup/unwind before catch_unwind:
        // Runtime is destroyed before this last owner can delete a directory.
        let owners = Arc::new(FixtureDirectories::default());
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(4)
            .enable_all()
            .build()
            .unwrap();
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            runtime.block_on(control(owners.clone()));
        }));
        // COMPLETE shutdown: cancel remaining detached async router jobs and
        // wait for their native blocking work. A timeout is not completion.
        // This may wait indefinitely for stuck blocking work; root R6 phase
        // timeout and PID cleanup remain the ultimate external hang bound.
        drop(runtime);
        // Release private directories after their runtime has shut down.
        drop(owners);
        if let Err(payload) = result {
            std::panic::resume_unwind(payload);
        }
    }

    struct JudgeEntry {
        respond: oneshot::Sender<StatusCode>,
    }
    #[derive(Clone)]
    struct ReceiverState {
        model: String,
        entered: async_mpsc::UnboundedSender<JudgeEntry>,
        posts: Arc<AtomicUsize>,
    }
    async fn model_list(State(s): State<ReceiverState>) -> Json<Value> {
        Json(json!({"object":"list","data":[{
            "id":s.model,"object":"model","context_window":32768,"max_output_tokens":1024
        }]}))
    }
    async fn judge(
        State(s): State<ReceiverState>,
        headers: axum::http::HeaderMap,
        Json(body): Json<Value>,
    ) -> (StatusCode, Json<Value>) {
        if headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            != Some(format!("Bearer {JUDGE_KEY}").as_str())
            || body["model"].as_str() != Some(s.model.as_str())
        {
            return (
                StatusCode::UNAUTHORIZED,
                Json(json!({"error":"fixture model/auth"})),
            );
        }
        s.posts.fetch_add(1, Ordering::SeqCst);
        let (respond, response) = oneshot::channel();
        let _ = s.entered.send(JudgeEntry { respond });
        let status = match tokio::time::timeout(HANG, response).await {
            Ok(Ok(status)) => status,
            _ => StatusCode::SERVICE_UNAVAILABLE,
        };
        if status != StatusCode::OK {
            return (
                status,
                Json(json!({"error":{"message":"inert fixture retry","type":"rate_limit"}})),
            );
        }
        (
            status,
            Json(json!({
                "id":"free-hook-lease-judge","object":"chat.completion","created":1,"model":s.model,
                "choices":[{"index":0,"message":{"role":"assistant","content":
                    json!({"action":"allow","confidence":0.99,"risk_level":"low",
                        "reasoning":"inert Free lease fixture","concerns":[],"suggestions":[],
                        "tier":"llm","judge_model":s.model}).to_string()},"finish_reason":"stop"}],
                "usage":{"prompt_tokens":1,"completion_tokens":1,"total_tokens":2}
            })),
        )
    }
    struct Fixture {
        fixture_root: std::path::PathBuf,
        built: crate::server::RouterBuildResult,
        entered: async_mpsc::UnboundedReceiver<JudgeEntry>,
        posts: Arc<AtomicUsize>,
        receiver: Option<tokio::task::JoinHandle<()>>,
        stop: Option<oneshot::Sender<()>>,
        requests: Vec<tokio::task::AbortHandle>,
        workers: Arc<Mutex<Vec<std::thread::JoinHandle<()>>>>,
    }
    impl Fixture {
        async fn new(owners: Arc<FixtureDirectories>) -> Self {
            let posts = Arc::new(AtomicUsize::new(0));
            let (sent, entered) = async_mpsc::unbounded_channel();
            let model = format!("free-hook-lease-{}", Uuid::new_v4().simple());
            let app = Router::new()
                .route("/v1/chat/completions", post(judge))
                .route("/v1/models", get(model_list))
                .with_state(ReceiverState {
                    model: model.clone(),
                    entered: sent,
                    posts: posts.clone(),
                });
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let endpoint = format!("http://{}", listener.local_addr().unwrap());
            let (stop, stopped) = oneshot::channel();
            let mut config = ModelWardenConfig::default_valid();
            config.enabled = true;
            config.heuristics_only = false;
            config.api_key = KEY.into();
            config.api_key_ref = None;
            config.proxy.host = "127.0.0.1".into();
            config.proxy.port = 0;
            config.proxy.model_discovery_interval_secs = 3600;
            config.route.clear();
            config.provider_accounts.clear();
            config.provider_models.clear();
            config.kill_switch.enabled = false;
            config.config_watch.enabled = false;
            config.audit.enabled = true;
            config.audit.log_allowed = true;
            config.audit.log_denied = true;
            config.loop_prevention.enabled = true;
            config.loop_prevention.max_consecutive = 1000;
            config.loop_prevention.max_denials_per_session = 1;
            config.loop_prevention.drop_connection_on_denial_limit = true;
            config.loop_prevention.behavioral.enabled = false;
            config.tool_chains.enabled = false;
            config.allocations.enabled = true;
            config.judge.review_policy = JudgeReviewPolicy::FlaggedOnly;
            config.judge.timeout_ms = 4000;
            config.judge.max_retries = 1;
            config.judge.retry_on_rate_limit = true;
            config.judge.provider_chain = vec![
                serde_json::from_value(json!({
                    "model":model,"endpoint":format!("{endpoint}/v1/chat/completions"),
                    "api_key":JUDGE_KEY
                }))
                .unwrap(),
            ];
            config.heuristic_patterns = vec![
                json!({"name":"lease-judged","pattern_type":{"ArgRegex":{"cmd":"echo","regex":JUDGED}},
                    "risk_level":"high","description":"inert judged fixture","enabled":"judge","allowed_dirs":null}),
                json!({"name":"lease-denied","pattern_type":{"ArgRegex":{"cmd":"echo","regex":DENIED}},
                    "risk_level":"high","description":"inert deny fixture","enabled":"true","allowed_dirs":null}),
            ];
            let root = owners.retain_new();
            let config_path = root.join("config.json");
            config.audit.log_dir = root.join("audit").display().to_string();
            config.logging.folder = root.join("logs").display().to_string();
            config.logging.console_output = false;
            config.kill_switch.sentinel_path = root.join("kill.sentinel").display().to_string();
            config.dashboard.interaction_log =
                Some(root.join("interactions.jsonl").display().to_string());
            mw_core::sensitive_file::write_sensitive_file_sync(
                &config_path,
                &serde_json::to_vec(&config).unwrap(),
            )
            .unwrap();
            let receiver = tokio::spawn(async move {
                let _ = axum::serve(listener, app)
                    .with_graceful_shutdown(async {
                        let _ = stopped.await;
                    })
                    .await;
            });
            let built = crate::server::build_router_with_config_path_and_kill_switch(
                Arc::new(RwLock::new(config.clone())),
                config_path,
            );
            // Startup allocation initialization is the executable's normal
            // responsibility; initialize this isolated fixture explicitly.
            let prepared = built
                .allocations_runtime
                .prepare_config(config.allocations.clone(), chrono::Utc::now())
                .await
                .unwrap();
            built.allocations_runtime.commit_config(prepared).unwrap();
            assert_eq!(built.state.judge_concurrency.max_permits().await, 1);
            assert!(built.client_key_ready);
            Self {
                fixture_root: root,
                built,
                entered,
                posts,
                receiver: Some(receiver),
                stop: Some(stop),
                requests: Vec::new(),
                workers: Arc::new(Mutex::new(Vec::new())),
            }
        }
        fn state(&self) -> AppState {
            self.built.state.clone()
        }
        fn request_future(
            &self,
            session: &str,
            command: &str,
            observer: Option<Arc<Observer>>,
        ) -> Pin<Box<dyn Future<Output = (StatusCode, Value)> + Send>> {
            let router = self.built.router.clone();
            let body = json!({"client":"claude-code","session_id":session,
                "tool_use_id":format!("lease-{}",Uuid::new_v4()),"tool_name":"Bash",
                "tool_input":{"command":command},"cwd":&self.fixture_root});
            Box::pin(async move {
                let run = async move {
                    let response = router
                        .oneshot(
                            Request::post("/v1/hooks/tool-call")
                                .header(header::CONTENT_TYPE, "application/json")
                                .header(header::AUTHORIZATION, format!("Bearer {KEY}"))
                                .body(Body::from(serde_json::to_vec(&body).unwrap()))
                                .unwrap(),
                        )
                        .await
                        .unwrap();
                    let status = response.status();
                    let bytes = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
                    (status, serde_json::from_slice(&bytes).unwrap())
                };
                match observer {
                    Some(o) => OBSERVER.scope(o, run).await,
                    None => run.await,
                }
            })
        }
        fn request(
            &mut self,
            session: &str,
            command: &str,
            observer: Option<Arc<Observer>>,
        ) -> Call {
            let task = tokio::spawn(self.request_future(session, command, observer));
            self.requests.push(task.abort_handle());
            Call(task)
        }
        fn evaluation(&mut self, session: &str, command: &str, observed: Arc<Observer>) -> Call {
            let state = self.state();
            let body = serde_json::to_vec(&json!({"client":"claude-code","session_id":session,
                "tool_use_id":format!("lease-inner-{}",Uuid::new_v4()),"tool_name":"Bash",
                "tool_input":{"command":command},"cwd":&self.fixture_root}))
            .unwrap();
            let hook = parse_request(&body).unwrap();
            let task = tokio::spawn(OBSERVER.scope(observed, async move {
                // Observe the production evaluation and tracker publication.
                let response = evaluate(&state, hook, std::time::Instant::now()).await;
                let status = response.status();
                let bytes = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
                (status, serde_json::from_slice(&bytes).unwrap())
            }));
            self.requests.push(task.abort_handle());
            Call(task)
        }
        async fn entry(&mut self) -> JudgeEntry {
            tokio::time::timeout(HANG, self.entered.recv())
                .await
                .unwrap()
                .unwrap()
        }
        async fn healthy(&mut self, session: &str) {
            let call = self.request(session, &format!("echo {JUDGED}"), None);
            let entry = self.entry().await;
            let _ = entry.respond.send(StatusCode::OK);
            let (status, body) = finish(call).await;
            assert_eq!(status, StatusCode::OK);
            assert_eq!(body["decision"], "none", "{body}");
            assert!(!self.rows(session).is_empty());
        }
        fn rows(&self, session: &str) -> Vec<mw_core::types::AuditEvent> {
            self.built
                .state
                .audit_store
                .events()
                .into_iter()
                .filter(|r| r.session_id == session)
                .collect()
        }
        async fn reusable(&mut self, session: &str) {
            let state = self.state();
            let writer = tokio::time::timeout(HANG, state.config_write_lock.lock())
                .await
                .unwrap();
            drop(writer);
            let publication =
                tokio::time::timeout(HANG, state.allocations_runtime.begin_publication())
                    .await
                    .unwrap();
            drop(publication);
            let permit = tokio::time::timeout(HANG, state.allocations_runtime.begin_evaluation())
                .await
                .unwrap()
                .unwrap();
            drop(permit);
            let gate = state
                .pipeline_templates
                .current()
                .session_gates()
                .gate(session);
            drop(tokio::time::timeout(HANG, gate.lock_owned()).await.unwrap());
            assert!(
                !tokio::time::timeout(HANG, state.kill_switch.is_active())
                    .await
                    .unwrap()
            );
            assert_eq!(state.judge_concurrency.waiting_live(), 0);
            assert_eq!(state.judge_concurrency.active_permits().await, 0);
            self.healthy(&format!("{session}-fresh")).await;
        }
        async fn close(&mut self) {
            for task in &self.requests {
                task.abort();
            }
            let settled = tokio::time::timeout(HANG + HANG + HANG, async {
                while self.requests.iter().any(|task| !task.is_finished()) {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .is_ok();
            // Join only after owned request completion proves prepared guards
            // have dropped. A timed-out cleanup is a test failure, not a pass.
            if settled {
                // Only positive completion makes an empty field truthful for Drop.
                self.requests.clear();
                let workers =
                    std::mem::take(&mut *self.workers.lock().unwrap_or_else(|p| p.into_inner()));
                for worker in workers {
                    let _ = worker.join();
                }
            }
            let mut clean = settled;
            if let Some(stop) = self.stop.take() {
                let _ = stop.send(());
            }
            if let Some(mut task) = self.receiver.take() {
                match tokio::time::timeout(HANG, &mut task).await {
                    Ok(result) => clean &= result.is_ok(),
                    Err(_) => {
                        task.abort();
                        let _ = task.await;
                        clean = false;
                    }
                }
            }
            self.built
                .allocations_runtime
                .stop_and_flush()
                .await
                .unwrap();
            assert!(clean, "owned runtime/receiver cleanup failed");
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            for task in &self.requests {
                task.abort();
            }
            if let Some(stop) = self.stop.take() {
                let _ = stop.send(());
            }
            if let Some(task) = &self.receiver {
                task.abort();
            }
            // Unexpected controller unwind: wait for aborted request cleanup
            // before joining a deferred destructor-observer worker. This runs
            // on a multithread test runtime; it never executes in admission,
            // in a prepared guard, or in the state destructor callback.
            let deadline = std::time::Instant::now() + HANG + HANG + HANG;
            while self.requests.iter().any(|task| !task.is_finished())
                && std::time::Instant::now() < deadline
            {
                std::thread::yield_now();
            }
            if self
                .requests
                .iter()
                .all(tokio::task::AbortHandle::is_finished)
            {
                let workers =
                    std::mem::take(&mut *self.workers.lock().unwrap_or_else(|p| p.into_inner()));
                for worker in workers {
                    let _ = worker.join();
                }
            }
            // On an unresolved task cleanup timeout this already-failing
            // test's Tokio runtime owns final task teardown; never join while
            // a prepared/admission guard could still be retained.
        }
    }
    struct Call(tokio::task::JoinHandle<(StatusCode, Value)>);
    impl Future for Call {
        type Output = Result<(StatusCode, Value), tokio::task::JoinError>;
        fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
            Pin::new(&mut self.0).poll(cx)
        }
    }
    impl Drop for Call {
        fn drop(&mut self) {
            self.0.abort();
        }
    }
    impl Call {
        fn abort(&self) {
            self.0.abort();
        }
    }
    async fn finish(task: Call) -> (StatusCode, Value) {
        tokio::time::timeout(HANG, task).await.unwrap().unwrap()
    }
    async fn finish_observed(
        mut call: Call,
        events: &mut async_mpsc::UnboundedReceiver<Event>,
    ) -> (StatusCode, Value) {
        loop {
            tokio::select! {
                result=&mut call=>return result.unwrap(),
                next=events.recv()=>release_setup_or_boundary(next.unwrap()).await,
                _=tokio::time::sleep(HANG+HANG)=>panic!("observed request cleanup hung"),
            }
        }
    }
    async fn event(events: &mut async_mpsc::UnboundedReceiver<Event>) -> Event {
        tokio::time::timeout(HANG, events.recv())
            .await
            .unwrap()
            .unwrap()
    }
    async fn replace_template(state: &AppState) {
        let _writer = state.config_write_lock.lock().await;
        let config = state.config.read().await.clone();
        let before = state.pipeline_templates.current();
        let parts = crate::server::pipeline_template_parts(state);
        let after = state
            .pipeline_templates
            .replace(PipelineTemplate::from_config(
                &config,
                parts,
                Arc::clone(before.session_gates()),
                before.generation() + 1,
            ));
        assert!(Arc::ptr_eq(before.session_gates(), after.session_gates()));
    }
    async fn release_setup_or_boundary(event: Event) {
        match event {
            Event::Setup(_, _, resume) => {
                let _ = resume.send(());
            }
            Event::Boundary(_, resume) => {
                let _ = resume.try_send(());
            }
            Event::Pending(_, _) => {}
        }
    }
    type Blocker = Box<dyn std::any::Any + Send>;
    async fn blocker(state: &AppState, session: &str, kind: Wait) -> Blocker {
        match kind {
            Wait::ConfigWriter => Box::new(state.config_write_lock.clone().lock_owned().await),
            Wait::ConfigRead => Box::new(state.config.clone().write_owned().await),
            Wait::AllocationCapture | Wait::AllocationEvaluation => {
                Box::new(state.allocations_runtime.begin_publication().await)
            }
            Wait::SessionGate => Box::new(
                state
                    .pipeline_templates
                    .current()
                    .session_gates()
                    .gate(session)
                    .lock_owned()
                    .await,
            ),
            Wait::KillSwitch => Box::new(state.kill_switch.hold_write_for_test().await),
        }
    }
    fn install_at(kind: Wait) -> Setup {
        match kind {
            Wait::AllocationEvaluation => Setup::CaptureReleased,
            Wait::KillSwitch => Setup::SessionAcquired,
            _ => Setup::BeforeAttempt,
        }
    }
    #[derive(Clone, Copy, Debug)]
    enum Cut {
        Abort,
        Healthy,
    }
    async fn t1(owners: Arc<FixtureDirectories>, kind: Wait, attempt: usize, cut: Cut) {
        let mut fx = Fixture::new(owners.clone()).await;
        let state = fx.state();
        let session = format!("t1-{kind:?}-{attempt}-{cut:?}-{}", Uuid::new_v4());
        // A seed must survive cancellation. Use a threshold above it, so the
        // ingress stopped-session branch is never the test's refusal source.
        state
            .session_denial_tracker
            .record_denial(&session, Some("seed"), 10, true);
        let before = state.session_denial_tracker.consecutive_denials(&session);
        let before_rows = fx.rows(&session).len();
        let before_posts = fx.posts.load(Ordering::SeqCst);
        let (observed, mut events) = channel();
        let mut call = fx.request(&session, &format!("echo {JUDGED}"), Some(observed.clone()));
        let mut held: Option<Blocker> = None;
        loop {
            let next = tokio::select! {
                e=events.recv()=>e.unwrap(),
                r=&mut call=>panic!("request finished before actual Pending: {r:?}"),
                _=tokio::time::sleep(HANG)=>panic!("actual wait witness hung"),
            };
            match next {
                Event::Setup(n, point, resume) => {
                    assert!(n <= 3);
                    if n < attempt && point == Setup::SessionAcquired {
                        replace_template(&state).await;
                    }
                    if n == attempt && point == install_at(kind) {
                        held = Some(blocker(&state, &session, kind).await);
                    }
                    let _ = resume.send(());
                }
                Event::Pending(n, point) if n == attempt && point == kind => break,
                other => release_setup_or_boundary(other).await,
            }
        }
        // The witness above came from the original Future::poll. Keep the
        // actual blocker alive until abort or successful resumption.
        if matches!(cut, Cut::Abort) {
            call.abort();
            let result = tokio::time::timeout(HANG, &mut call).await.unwrap();
            assert!(result.unwrap_err().is_cancelled());
        } else {
            drop(held.take());
            loop {
                tokio::select! {
                    result=&mut call=>{
                        let (status,body)=result.unwrap();
                        assert_eq!(status,StatusCode::OK);
                        assert_eq!(body["decision"],"none"); break;
                    }
                    entry=fx.entered.recv()=>{
                        let _=entry.unwrap().respond.send(StatusCode::OK);
                    }
                    next=events.recv()=>{
                        release_setup_or_boundary(next.unwrap()).await;
                    }
                    _=tokio::time::sleep(HANG)=>panic!("healthy real waiter did not finish"),
                }
            }
        }
        if !matches!(cut, Cut::Healthy) {
            assert_eq!(observed.pipeline_entries.load(Ordering::SeqCst), 0);
            assert_eq!(fx.posts.load(Ordering::SeqCst), before_posts);
            assert_eq!(fx.rows(&session).len(), before_rows);
            assert_eq!(
                state.session_denial_tracker.consecutive_denials(&session),
                before
            );
            assert!(!state.session_denial_tracker.is_dropped(&session, true));
        }
        drop(held);
        drop(events); // no controller remains queued on a request
        assert!(!observed.failed.load(Ordering::SeqCst));
        fx.reusable(&session).await;
        if !matches!(cut, Cut::Healthy) {
            assert_eq!(fx.rows(&session).len(), before_rows);
            assert_eq!(
                state.session_denial_tracker.consecutive_denials(&session),
                before
            );
        }
        fx.close().await;
    }

    #[test]
    fn lease_t1_cancel_on_each_real_wait_and_attempt() {
        run_owned(|owners| async move {
            assert_eq!(NAMES.len(), 7); // declared inventory; not execution evidence
            for kind in [
                Wait::ConfigWriter,
                Wait::ConfigRead,
                Wait::AllocationCapture,
                Wait::AllocationEvaluation,
                Wait::SessionGate,
                Wait::KillSwitch,
            ] {
                for attempt in 1..=3 {
                    t1(owners.clone(), kind, attempt, Cut::Abort).await;
                }
            }
        });
    }
    #[test]
    fn lease_t1_healthy_pending_and_three_attempt_bound() {
        run_owned(|owners| async move {
            for kind in [
                Wait::ConfigWriter,
                Wait::ConfigRead,
                Wait::AllocationCapture,
                Wait::AllocationEvaluation,
                Wait::SessionGate,
                Wait::KillSwitch,
            ] {
                for attempt in 1..=3 {
                    t1(owners.clone(), kind, attempt, Cut::Healthy).await;
                }
            }
            let mut fx = Fixture::new(owners.clone()).await;
            let state = fx.state();
            let (observed, mut events) = channel();
            let mut call = fx.request("t1-cap", "echo inert", Some(observed.clone()));
            let mut attempts = 0;
            let result = loop {
                tokio::select! {
                    r=&mut call=>break r.unwrap(),
                    e=events.recv()=>match e.unwrap() {
                        Event::Setup(n,Setup::BeforeAttempt,resume)=>{
                            assert_eq!(n,attempts+1); attempts=n; let _=resume.send(());
                        }
                        Event::Setup(_,Setup::SessionAcquired,resume)=>{
                            replace_template(&state).await; let _=resume.send(());
                        }
                        other=>release_setup_or_boundary(other).await,
                    },
                    _=tokio::time::sleep(HANG)=>panic!("retry bound hung"),
                }
            };
            assert_eq!(attempts, 3);
            assert_eq!(result.0, StatusCode::SERVICE_UNAVAILABLE);
            assert!(fx.rows("t1-cap").is_empty());
            assert_eq!(fx.posts.load(Ordering::SeqCst), 0);
            drop(events);
            fx.reusable("t1-cap").await;
            fx.close().await;
        });
    }

    #[test]
    fn lease_t2_entered_allow_audit_precedes_tracker_publication() {
        run_owned(|owners| async move {
            let mut fx = Fixture::new(owners.clone()).await;
            let session = "t2-entered-allow";
            let state = fx.state();
            state
                .session_denial_tracker
                .record_denial(session, Some("seed"), 10, true);
            assert_eq!(state.session_denial_tracker.consecutive_denials(session), 1);
            let before = fx.rows(session).len();
            let (observed, mut events) = channel();
            let call = fx.evaluation(session, &format!("echo {JUDGED}"), observed.clone());
            loop {
                tokio::select! {
                    entry=fx.entered.recv()=>{let _=entry.unwrap().respond.send(StatusCode::OK);}
                    next=events.recv()=>match next.unwrap() {
                        Event::Boundary(Boundary::TrackerPrepared,resume)=>{
                            // Real evaluation must already have logged its Allow.
                            let rows=fx.rows(session);
                            assert!(rows.len()>before);
                            assert_eq!(observed.pipeline_entries.load(Ordering::SeqCst),1);
                            assert!(rows.iter().all(|r|r.decision_source!="session_stopped"));
                            let _=resume.try_send(());
                            break;
                        }
                        other=>release_setup_or_boundary(other).await,
                    },
                    _=tokio::time::sleep(HANG)=>panic!("prepared cutoff not reached"),
                }
            }
            let result = finish_observed(call, &mut events).await;
            assert_eq!(result.0, StatusCode::OK);
            assert_eq!(result.1["decision"], "none");
            assert_eq!(state.session_denial_tracker.consecutive_denials(session), 0);
            assert!(!state.session_denial_tracker.is_dropped(session, true));
            let rows = fx.rows(session);
            assert_eq!(rows.len(), before + 1);
            assert!(rows.iter().all(|r| r.decision_source != "session_stopped"));
            assert_eq!(fx.posts.load(Ordering::SeqCst), 1);
            drop(events);
            fx.reusable(session).await;
            fx.close().await;
        });
    }

    // Callback owns only bounded channels and a result byte. The worker owns
    // the tracker references and performs the guarded observation itself.
    struct DropWitness {
        action: Option<DropAction>,
        result: Arc<AtomicUsize>,
        worker: Option<std::thread::JoinHandle<()>>,
        deferred: Arc<Mutex<Vec<std::thread::JoinHandle<()>>>>,
    }
    impl DropWitness {
        fn new(
            state: AppState,
            session: String,
            deferred: Arc<Mutex<Vec<std::thread::JoinHandle<()>>>>,
        ) -> Self {
            let (start, started) = mpsc::sync_channel(1);
            let (answer, answered) = mpsc::sync_channel(1);
            let answered = Mutex::new(answered);
            let result = Arc::new(AtomicUsize::new(0));
            let output = result.clone();
            let worker = std::thread::spawn(move || {
                if started.recv_timeout(HANG).is_ok() {
                    let held = state
                        .session_denial_tracker
                        .shard_is_held_for_test(&session);
                    let _ = answer.try_send(held);
                }
            });
            let action = Box::new(move || {
                let value = if start.try_send(()).is_err() {
                    3
                } else {
                    match answered.lock() {
                        Ok(rx) => match rx.recv_timeout(HANG) {
                            Ok(true) => 1,
                            Ok(false) => 2,
                            Err(_) => 3,
                        },
                        Err(_) => 3,
                    }
                };
                output.store(value, Ordering::SeqCst);
            });
            Self {
                action: Some(action),
                result,
                worker: Some(worker),
                deferred,
            }
        }
        fn install(&mut self, observer: &Arc<Observer>) {
            *observer.drop_action.lock().unwrap() = self.action.take();
        }
        fn finish(mut self) {
            // Only call AFTER owning request/prepared guard completion.
            if let Some(worker) = self.worker.take() {
                worker.join().unwrap();
            }
            assert_eq!(self.result.load(Ordering::SeqCst), 1);
        }
    }
    impl Drop for DropWitness {
        fn drop(&mut self) {
            drop(self.action.take());
            // Channel receive is bounded. An unexpected wait is released
            // by prepared-state unwind before normal finish().
            // Transfer ownership; fixture cleanup first settles request guards.
            if let Some(worker) = self.worker.take() {
                self.deferred
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .push(worker);
            }
        }
    }
    #[test]
    fn lease_t3_tracker_drop_order_commit_and_unwind() {
        run_owned(|owners| async move {
            for mode in ["commit", "unwind"] {
                let mut fx = Fixture::new(owners.clone()).await;
                let session = format!("t3-{mode}");
                let state = fx.state();
                state
                    .session_denial_tracker
                    .record_denial(&session, Some("seed"), 10, true);
                let (observed, mut events) = channel();
                let mut witness =
                    DropWitness::new(state.clone(), session.clone(), fx.workers.clone());
                witness.install(&observed);
                observed
                    .unwind_after_prepare
                    .store(mode == "unwind", Ordering::SeqCst);
                let mut call = fx.request(&session, "echo inert", Some(observed.clone()));
                let result = loop {
                    tokio::select! {
                        r=&mut call=>break r,
                        e=events.recv()=>match e.unwrap() {
                            Event::Boundary(Boundary::TrackerPrepared,resume)=>{
                                let _=resume.try_send(());
                            }
                            other=>release_setup_or_boundary(other).await,
                        },
                        _=tokio::time::sleep(HANG+HANG)=>panic!("drop ordering hung"),
                    }
                };
                let attached = observed.attached.load(Ordering::SeqCst);
                witness.finish();
                assert!(attached);
                match mode {
                    "unwind" => assert!(result.unwrap_err().is_panic()),
                    _ => {
                        let r = result.unwrap();
                        assert_eq!(r.1["decision"], "none");
                    }
                }
                assert_eq!(
                    state.session_denial_tracker.consecutive_denials(&session),
                    if mode == "commit" { 0 } else { 1 }
                );
                drop(events);
                fx.reusable(&session).await;
                fx.close().await;
            }
            // Missing-key reservation unwind: no persistent blank entry can
            // promote a later explicit Neutral into a stopped session.
            let mut fx = Fixture::new(owners.clone()).await;
            let state = fx.state();
            let (observed, mut events) = channel();
            observed.unwind_after_prepare.store(true, Ordering::SeqCst);
            let mut call = fx.request("t3-missing", &format!("echo {DENIED}"), Some(observed));
            loop {
                tokio::select! {
                    r=&mut call=>{assert!(r.unwrap_err().is_panic());break;}
                    e=events.recv()=>release_setup_or_boundary(e.unwrap()).await,
                    _=tokio::time::sleep(HANG)=>panic!("reservation unwind hung"),
                }
            }
            assert_eq!(
                state
                    .session_denial_tracker
                    .consecutive_denials("t3-missing"),
                0
            );
            assert!(!state.session_denial_tracker.is_dropped("t3-missing", true));
            let mut no_entry = state.session_denial_tracker.prepare_stopped_or_record(
                "t3-missing",
                None,
                SessionOutcome::Neutral,
                1,
            );
            assert!(!no_entry.observe_state_drop_for_test(|| {}));
            drop(no_entry);
            drop(events);
            fx.reusable("t3-missing").await;
            fx.close().await;
        });
    }

    #[test]
    fn lease_t3_shard_contention_leaves_the_config_writer_available() {
        run_owned(|owners| async move {
            for outcome in [SessionOutcome::Denied, SessionOutcome::Allowed] {
                let mut fx = Fixture::new(owners.clone()).await;
                let state = fx.state();
                let session = format!("t3-contention-{outcome:?}");
                state
                    .session_denial_tracker
                    .record_denial(&session, Some("seed"), 10, true);
                let tracker = state.session_denial_tracker.clone();
                let key = session.clone();
                let (ready, readied) = mpsc::sync_channel(1);
                let (release, released) = mpsc::sync_channel(1);
                let mut holder = None;
                let mut holder_inputs = Some((tracker, key, ready, released));
                let (observed, mut events) = channel();
                let command = if matches!(outcome, SessionOutcome::Denied) {
                    format!("echo {DENIED}")
                } else {
                    "echo inert".into()
                };
                let mut call = fx.request(&session, &command, Some(observed));
                loop {
                    match event(&mut events).await {
                        Event::Boundary(Boundary::BeforeTrackerPrepare, resume) => {
                            let (tracker, key, ready, released) = holder_inputs.take().unwrap();
                            holder = Some(std::thread::spawn(move || {
                                let held = tracker.prepare_stopped_or_record(
                                    &key,
                                    None,
                                    SessionOutcome::Neutral,
                                    10,
                                );
                                let _ = ready.try_send(());
                                let _ = released.recv_timeout(HANG + HANG);
                                drop(held);
                            }));
                            readied.recv_timeout(HANG).unwrap();
                            let _ = resume.try_send(());
                            break;
                        }
                        other => release_setup_or_boundary(other).await,
                    }
                }
                let writer = tokio::time::timeout(HANG, state.config_write_lock.lock()).await;
                let writer_available = writer.is_ok();
                drop(writer);
                let _ = release.try_send(());
                holder.take().unwrap().join().unwrap();
                assert!(
                    writer_available,
                    "a held tracker shard kept the config writer"
                );
                let response = loop {
                    tokio::select! {
                        r=&mut call=>break r.unwrap(),
                        e=events.recv()=>release_setup_or_boundary(e.unwrap()).await,
                        _=tokio::time::sleep(HANG)=>panic!("contention request hung"),
                    }
                };
                assert_eq!(response.0, StatusCode::OK);
                let denied = matches!(outcome, SessionOutcome::Denied);
                assert_eq!(response.1["decision"], if denied { "deny" } else { "none" });
                let strikes = state.session_denial_tracker.consecutive_denials(&session);
                assert!(if denied { strikes > 0 } else { strikes == 0 });
                drop(events);
                fx.reusable(&session).await;
                fx.close().await;
            }
        });
    }

    async fn waiting_one(state: &AppState) {
        tokio::time::timeout(HANG, async {
            loop {
                if state.judge_concurrency.waiting_live() == 1 {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert_eq!(state.judge_concurrency.active_permits().await, 1);
    }
    #[test]
    fn lease_t6_real_free_slot_cancel_and_entered_transport() {
        run_owned(|owners| async move {
            let mut fx = Fixture::new(owners.clone()).await;
            let state = fx.state();
            let first = fx.request("t6-first", &format!("echo {JUDGED}"), None);
            let entered = fx.entry().await;
            let mut second = fx.request("t6-second", &format!("echo {JUDGED}"), None);
            waiting_one(&state).await;
            assert_eq!(fx.posts.load(Ordering::SeqCst), 1);
            second.abort();
            let cancelled = tokio::time::timeout(HANG, &mut second).await.unwrap();
            assert!(cancelled.unwrap_err().is_cancelled());
            assert_eq!(state.judge_concurrency.waiting_live(), 0);
            assert!(fx.entered.try_recv().is_err());
            let _ = entered.respond.send(StatusCode::OK);
            let first_result = finish(first).await;
            assert_eq!(first_result.0, StatusCode::OK);
            assert_eq!(first_result.1["decision"], "none");
            assert_eq!(fx.posts.load(Ordering::SeqCst), 1);
            let entered_rows = fx.rows("t6-first");
            assert_eq!(entered_rows.len(), 1); // entered transport stays truthful
            let observation = entered_rows[0].judge_observation.as_ref().unwrap();
            assert_eq!(observation.outbound_post_count, 1);
            assert_eq!(observation.response_observed_count, 1);
            assert_eq!(
                observation.original_judge_action,
                Some(mw_core::types::JudgeAction::Allow)
            );
            assert!(fx.rows("t6-second").is_empty());
            assert_eq!(
                state
                    .session_denial_tracker
                    .consecutive_denials("t6-second"),
                0
            );
            fx.reusable("t6-second").await;
            fx.close().await;
        });
    }
    #[test]
    fn lease_t6_non_judged_request_completes_during_a_live_slot() {
        run_owned(|owners| async move {
            let mut fx = Fixture::new(owners.clone()).await;
            let state = fx.state();
            let holder = fx.request("t6-holder", &format!("echo {JUDGED}"), None);
            let entered = fx.entry().await;
            assert_eq!(state.judge_concurrency.active_permits().await, 1);
            let (observed, mut events) = channel();
            let mut call = fx.request("t6-no-judge", "echo inert", Some(observed));
            let result = loop {
                tokio::select! {
                    r=&mut call=>break r.unwrap(),
                    e=events.recv()=>release_setup_or_boundary(e.unwrap()).await,
                    _=tokio::time::sleep(HANG)=>panic!("no-judge counterpart hung"),
                }
            };
            assert_eq!(result.0, StatusCode::OK);
            assert_eq!(result.1["decision"], "none");
            assert_eq!(state.judge_concurrency.active_permits().await, 1);
            assert_eq!(fx.posts.load(Ordering::SeqCst), 1);
            assert_eq!(fx.rows("t6-no-judge").len(), 1);
            let _ = entered.respond.send(StatusCode::OK);
            assert_eq!(finish(holder).await.1["decision"], "none");
            drop(events);
            fx.reusable("t6-no-judge").await;
            fx.close().await;
        });
    }
}
