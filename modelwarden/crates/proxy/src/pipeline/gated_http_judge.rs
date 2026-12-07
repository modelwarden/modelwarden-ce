//! Gated fake judge over loopback HTTP (plan §7.0) for state-level tests,
//! where the template's pipelines use the real judge client. Every judge
//! request announces its body on `arrivals` and waits for one `release`
//! permit; `respond_500` makes it fail (judge unavailable). A request the
//! client abandons (deadline, cancellation) leaves `in_flight` again.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use axum::{Json, Router, extract::State, http::StatusCode, routing::post};
use serde_json::{Value, json};
use tokio::sync::{Semaphore, mpsc};

struct GateState {
    in_flight: AtomicU32,
    high_water: AtomicU32,
    arrivals: mpsc::UnboundedSender<String>,
    release: Semaphore,
    respond_500: AtomicBool,
}

pub(crate) struct GatedHttpJudge {
    pub(crate) endpoint: String,
    state: Arc<GateState>,
    arrivals: mpsc::UnboundedReceiver<String>,
    server: tokio::task::JoinHandle<()>,
}

impl Drop for GatedHttpJudge {
    fn drop(&mut self) {
        // Held requests end with the server.
        self.state.release.close();
        self.server.abort();
    }
}

struct InFlight(Arc<GateState>);

impl Drop for InFlight {
    fn drop(&mut self) {
        self.0.in_flight.fetch_sub(1, Ordering::SeqCst);
    }
}

async fn judge(
    State(state): State<Arc<GateState>>,
    Json(body): Json<Value>,
) -> (StatusCode, Json<Value>) {
    let now = state.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
    let _in_flight = InFlight(Arc::clone(&state));
    state.high_water.fetch_max(now, Ordering::SeqCst);
    let _ = state.arrivals.send(body.to_string());
    match state.release.acquire().await {
        Ok(permit) => permit.forget(),
        Err(_) => {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(json!({"error": "closed"})),
            );
        }
    }
    if state.respond_500.load(Ordering::SeqCst) {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": {"message": "gated judge failure"}})),
        );
    }
    let verdict = json!({
        "action": "allow", "confidence": 0.95, "risk_level": "low",
        "reasoning": "gated judge allow", "concerns": [], "suggestions": [],
        "tier": "llm", "judge_model": "gated-model"
    });
    (
        StatusCode::OK,
        Json(json!({"choices": [{"message": {"role": "assistant",
            "content": verdict.to_string()}, "finish_reason": "stop"}]})),
    )
}

pub(crate) async fn spawn() -> GatedHttpJudge {
    let (sender, arrivals) = mpsc::unbounded_channel();
    let state = Arc::new(GateState {
        in_flight: AtomicU32::new(0),
        high_water: AtomicU32::new(0),
        arrivals: sender,
        release: Semaphore::new(0),
        respond_500: AtomicBool::new(false),
    });
    let app = Router::new()
        .route("/v1/chat/completions", post(judge))
        .route("/v1/responses", post(judge))
        .with_state(Arc::clone(&state));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    GatedHttpJudge {
        endpoint: format!("http://{address}"),
        state,
        arrivals,
        server,
    }
}

impl GatedHttpJudge {
    /// A judge provider chain entry for this judge.
    pub(crate) fn provider(&self) -> mw_core::config::JudgeProvider {
        serde_json::from_value(json!({
            "name": "gated-judge", "model": "gated-model",
            "endpoint": self.endpoint, "api_key": "synthetic-gated-judge-key"
        }))
        .unwrap()
    }

    /// Point `config`'s judge at this fake: one provider, no retries, no
    /// self-consistency, and a request timeout longer than any held call.
    pub(crate) fn configure(&self, config: &mut mw_core::config::ModelWardenConfig) {
        config.heuristics_only = false;
        config.judge.provider_chain = vec![self.provider()];
        config.judge.self_consistency = false;
        config.judge.retry_on_rate_limit = false;
        config.judge.max_retries = 0;
        config.judge.timeout_ms = 60_000;
    }

    /// The body of the next judge request (the prompt names the tool call).
    pub(crate) async fn arrival(&mut self) -> String {
        tokio::time::timeout(std::time::Duration::from_secs(20), self.arrivals.recv())
            .await
            .expect("hang guard: no judge request arrived")
            .expect("gated judge stopped")
    }

    pub(crate) fn has_unseen_arrival(&mut self) -> bool {
        !self.arrivals.is_empty()
    }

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
