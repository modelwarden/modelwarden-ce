//! Per-evaluation, task-scoped judge transport observation. No network work,
//! payload capture or global cross-evaluation mutable state lives here.

use std::future::Future;
use std::sync::{Arc, Mutex};

use mw_core::config::ProviderConfig;
use mw_core::judge_observation::{
    EvaluationOrigin, JudgeObservation, JudgeProviderFailure, JudgeProviderIdentity,
    JudgeRequestMeasurement, JudgeRequestObservation, JudgeRequestOutcome, JudgeTransport,
    JudgeTransportFailure, MAX_PROVIDER_FAILURES,
};

const MAX_REQUEST_DETAILS: usize = 32;
const MAX_IDENTITY_CHARS: usize = 256;

tokio::task_local! {
    static OBSERVER: Arc<Mutex<State>>;
    static SELF_CONSISTENCY_ROUND: u32;
}

#[cfg(feature = "test-helpers")]
pub(crate) fn lab_evaluation_id() -> Option<uuid::Uuid> {
    OBSERVER
        .try_with(|state| state.lock().ok().map(|s| s.observation.evaluation_id))
        .ok()
        .flatten()
}

struct State {
    observation: JudgeObservation,
    last_provider: Option<JudgeProviderIdentity>,
    /// Internal in-memory identity & `(endpoint, model)` of the CURRENTLY
    /// in-flight outbound HTTP request. Cleared immediately when the request
    /// finishes (`body_read`, `failed_before_headers`, `discard`) so a later
    /// cancellation during 429 backoff sleep, post-200 tool reads, or auth
    /// resolution never misattributes timeout doom to a finished slot.
    active_request: Option<(JudgeProviderIdentity, (String, String))>,
    /// Populated ONLY when an in-flight `RequestGuard` is dropped without
    /// finishing (cancelled mid-HTTP-request by `observe_until`). Cleared on
    /// any new request start, normal finish, or explicit `note_provider_failure`.
    cancelled_request: Option<(JudgeProviderIdentity, (String, String))>,
    /// What the last HTTP error answer said, taken from its whole body at the
    /// send point, for the failure it ends (review #21289).
    http_error_detail: Option<String>,
}

/// Outcome of [`observe_until`]: preserves the complete [`JudgeObservation`]
/// even when `deadline` cancels the inner future, and reports the interrupted
/// `(endpoint, model)` slot so the pipeline can record timeout doom.
pub(crate) struct ObservedOutcome<T> {
    pub(crate) output: Option<T>,
    pub(crate) observation: JudgeObservation,
    pub(crate) timed_out_slot: Option<(String, String)>,
}

pub async fn observe<F: Future>(
    origin: EvaluationOrigin,
    future: F,
) -> (F::Output, JudgeObservation) {
    let state = Arc::new(Mutex::new(State {
        observation: JudgeObservation::new(origin),
        last_provider: None,
        active_request: None,
        cancelled_request: None,
        http_error_detail: None,
    }));
    let output = OBSERVER.scope(Arc::clone(&state), future).await;
    let observation = state
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .observation
        .clone();
    (output, observation)
}

/// Run `future` inside an observer scope bounded by `deadline`. When `deadline`
/// elapses, `future` is dropped first (running [`RequestGuard::drop`] and any
/// `HalfOpenPermit::drop`), the interrupted provider is recorded with
/// [`JudgeFailureCause::HookDeadline`] (hooks) or [`JudgeFailureCause::Timeout`]
/// (non-hooks), and the full [`JudgeObservation`] + in-flight slot key are
/// returned instead of discarded (Antinomy #002 Bug #4).
pub(crate) async fn observe_until<F: Future>(
    origin: EvaluationOrigin,
    deadline: Option<tokio::time::Instant>,
    is_hook_deadline: bool,
    started: std::time::Instant,
    future: F,
) -> ObservedOutcome<F::Output> {
    let state = Arc::new(Mutex::new(State {
        observation: JudgeObservation::new(origin),
        last_provider: None,
        active_request: None,
        cancelled_request: None,
        http_error_detail: None,
    }));
    let scoped = OBSERVER.scope(Arc::clone(&state), future);
    let output = match deadline {
        Some(deadline) => tokio::time::timeout_at(deadline, scoped).await.ok(),
        None => Some(scoped.await),
    };
    let mut guard = state.lock().unwrap_or_else(|e| e.into_inner());
    let timed_out_slot = if output.is_none() {
        let cause = if is_hook_deadline {
            mw_core::judge_observation::JudgeFailureCause::HookDeadline
        } else {
            mw_core::judge_observation::JudgeFailureCause::Timeout
        };
        // Only attribute timeout/deadline doom when an outbound HTTP request
        // was genuinely in-flight and cancelled by this deadline drop — never
        // when cancelled during 429 sleep, post-200 tool reads, or auth setup.
        if let Some((provider, slot_key)) = guard.cancelled_request.take() {
            let mut failure = JudgeProviderFailure::new(&provider.name, &provider.model, cause);
            failure.elapsed_ms =
                Some(u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX));
            if guard.observation.provider_failures.len() < MAX_PROVIDER_FAILURES {
                guard.observation.provider_failures.push(failure);
            }
            Some(slot_key)
        } else {
            None
        }
    } else {
        None
    };
    let observation = guard.observation.clone();
    ObservedOutcome {
        output,
        observation,
        timed_out_slot,
    }
}

pub(crate) async fn self_consistency_round<F: Future>(round: u32, future: F) -> F::Output {
    SELF_CONSISTENCY_ROUND.scope(round, future).await
}

pub(crate) fn current_self_consistency_round() -> u32 {
    SELF_CONSISTENCY_ROUND.try_with(|round| *round).unwrap_or(0)
}

/// Called only after parsing an actual successful provider exchange as a verdict.
pub(crate) fn note_completed_verdict() {
    let _ = OBSERVER.try_with(|state| {
        let mut state = state.lock().unwrap_or_else(|e| e.into_inner());
        state.observation.selected_provider = state.last_provider.clone();
    });
}

/// Why a provider gave no verdict (owner request 3), kept for the audit row.
/// Only the original round: a failed self-consistency round never makes the
/// call's judge unavailable. At most [`MAX_PROVIDER_FAILURES`] per evaluation.
pub(crate) fn note_provider_failure(failure: JudgeProviderFailure) {
    if SELF_CONSISTENCY_ROUND.try_with(|round| *round).unwrap_or(0) > 0 {
        return;
    }
    let _ = OBSERVER.try_with(|state| {
        let mut state = state.lock().unwrap_or_else(|e| e.into_inner());
        state.cancelled_request = None;
        let failures = &mut state.observation.provider_failures;
        if failures.len() < MAX_PROVIDER_FAILURES {
            failures.push(failure);
        }
    });
}

/// How many providers the chain can ask (see
/// [`JudgeObservation::providers_in_play`]); the original round only.
pub(crate) fn note_providers_in_play(count: usize) {
    if SELF_CONSISTENCY_ROUND.try_with(|round| *round).unwrap_or(0) > 0 {
        return;
    }
    let _ = OBSERVER.try_with(|state| {
        state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .observation
            .providers_in_play = Some(u32::try_from(count).unwrap_or(u32::MAX));
    });
}

/// An HTTP error answer's detail, from its whole body (masked, bounded); it
/// replaces any earlier one.
pub(crate) fn note_http_error_detail(detail: Option<String>) {
    let _ = OBSERVER.try_with(|state| {
        state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .http_error_detail = detail;
    });
}

/// The last HTTP error answer's detail, taken so it never names a later
/// failure.
pub(crate) fn take_http_error_detail() -> Option<String> {
    OBSERVER
        .try_with(|state| {
            state
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .http_error_detail
                .take()
        })
        .ok()
        .flatten()
}

pub(crate) fn take_selected_provider() -> Option<JudgeProviderIdentity> {
    OBSERVER
        .try_with(|state| {
            state
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .observation
                .selected_provider
                .take()
        })
        .ok()
        .flatten()
}

pub(crate) fn set_selected_provider(provider: Option<JudgeProviderIdentity>) {
    let _ = OBSERVER.try_with(|state| {
        state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .observation
            .selected_provider = provider;
    });
}

/// The observed transport of a prepared request: what was actually sent, not
/// a guess from the body's keys.
pub(crate) fn observed_transport(
    transport: mw_core::judge_core::ProviderTransport,
) -> JudgeTransport {
    match transport {
        mw_core::judge_core::ProviderTransport::ChatCompletions => JudgeTransport::ChatCompletions,
        mw_core::judge_core::ProviderTransport::OpenAiResponses => JudgeTransport::Responses,
        mw_core::judge_core::ProviderTransport::AnthropicMessages => JudgeTransport::Messages,
        mw_core::judge_core::ProviderTransport::GeminiGenerateContent => {
            JudgeTransport::GenerateContent
        }
    }
}

/// Build first, so malformed headers/request builders do not count as outbound
/// work. Count immediately before invoking the HTTP client's executor, below
/// every retry, OAuth resend, fallback and multi-turn loop.
pub(crate) async fn send_request(
    client: &reqwest::Client,
    builder: reqwest::RequestBuilder,
    provider: &ProviderConfig,
    transport: JudgeTransport,
    multi_turn: bool,
    oauth_resend: bool,
) -> Result<ObservedResponse, mw_core::judge_core::JudgeAttemptError> {
    let request = builder
        .build()
        .map_err(crate::judge_client::judge_transport_error)?;
    let identity = JudgeProviderIdentity {
        name: provider.name.chars().take(MAX_IDENTITY_CHARS).collect(),
        model: provider.model.chars().take(MAX_IDENTITY_CHARS).collect(),
        endpoint_origin: request.url().origin().ascii_serialization(),
        transport,
    };
    // Counted per slot until this request ends, however it ends (U26 T4):
    // for an answered request, when its body has been read.
    let (in_flight, slot) =
        crate::judge_slot_load::enter(&identity.endpoint_origin, &identity.model);
    let slot_key = (provider.endpoint.clone(), provider.model.clone());
    let mut guard = RequestGuard::start(
        identity,
        slot_key,
        multi_turn,
        oauth_resend,
        in_flight,
        slot,
    );
    // A configured Claude.ai token never follows a redirect (review #20477
    // finding 1); a 3xx is then an unsuccessful judge answer. The request's own
    // judge timeout bounds the connect as well.
    let connect_timeout_secs =
        mw_core::config::UpstreamTimeoutConfig::default().connect_timeout_secs;
    match crate::forward::execute_upstream(
        client,
        request,
        connect_timeout_secs,
        provider.post_quantum_key_exchange,
    )
    .await
    {
        Ok(response) => {
            guard.headers(response.status().as_u16());
            Ok(ObservedResponse { response, guard })
        }
        Err(crate::forward::UpstreamExecuteError::Reqwest(error)) => {
            guard.failed_before_headers(transport_failure(&error));
            Err(crate::judge_client::judge_transport_error(error))
        }
        Err(crate::forward::UpstreamExecuteError::Disallowed) => {
            guard.failed_before_headers(JudgeTransportFailure::Other);
            Err(mw_core::judge_core::JudgeAttemptError::Transport(
                "judge endpoint disallowed by egress policy".into(),
            ))
        }
    }
}

/// A judge response whose headers have arrived. Its POST stays measured, and
/// counted in flight on its slot, until the body has been read to the end,
/// the read fails, or this is dropped (Coordinator, Reviewer/Judge #12902).
pub(crate) struct ObservedResponse {
    response: reqwest::Response,
    guard: RequestGuard,
}

impl ObservedResponse {
    pub(crate) fn status(&self) -> reqwest::StatusCode {
        self.response.status()
    }

    /// The provider's `Retry-After`, as seconds from now, when it sent one
    /// this proxy reads (review #27319): the throttle backoff honours it.
    pub(crate) fn retry_after_secs(&self) -> Option<u64> {
        let value = self
            .response
            .headers()
            .get(reqwest::header::RETRY_AFTER)?
            .to_str()
            .ok()?;
        mw_core::judge_cooldown::parse_retry_after(value, crate::response::current_unix_time())
    }

    /// [`crate::judge_subscription::read_success_body`], measured. A read the
    /// connection ended (it broke or timed out after the headers) is the
    /// transport failure a failed send is, as the request's measurement
    /// records it, never an answer without a readable verdict (review #22106).
    /// A complete body that cannot be taken (too large, not a completed
    /// stream) stays `InvalidVerdict`.
    pub(crate) async fn read_success_body(
        self,
        chatgpt_subscription: bool,
    ) -> Result<Vec<u8>, mw_core::judge_core::JudgeAttemptError> {
        let Self {
            response,
            mut guard,
        } = self;
        let read =
            crate::judge_subscription::read_success_body(response, chatgpt_subscription).await;
        guard.body_read(&read);
        read.map_err(|error| match error.transport {
            Some(transport) => crate::judge_client::judge_transport_error(transport),
            None => mw_core::judge_core::JudgeAttemptError::InvalidVerdict(error.message),
        })
    }

    /// [`crate::judge_subscription::read_error_body`], measured.
    pub(crate) async fn read_error_body(self) -> Result<Vec<u8>, String> {
        let Self {
            response,
            mut guard,
        } = self;
        let read = crate::judge_subscription::read_error_body(response).await;
        guard.body_read(&read);
        read.map_err(|error| error.message)
    }

    /// End the POST without reading its body: the stale 401 before an OAuth
    /// refresh, so the resend is not counted in flight behind it.
    pub(crate) fn discard(self) {
        let Self {
            response,
            mut guard,
        } = self;
        drop(response);
        guard.finish(None);
    }
}

/// The fixed label for a transport failure, by the same classes as
/// [`crate::judge_client::judge_transport_error`].
fn transport_failure(error: &reqwest::Error) -> JudgeTransportFailure {
    if error.is_timeout() {
        JudgeTransportFailure::Timeout
    } else if error.is_connect() {
        JudgeTransportFailure::Connect
    } else {
        JudgeTransportFailure::Other
    }
}

/// One judge POST, from just before it is sent until it ends. Writes to the
/// observation captured at start, never through the task-local, so a
/// cancelled evaluation's unwinding still records it.
struct RequestGuard {
    state: Option<Arc<Mutex<State>>>,
    detail_index: Option<usize>,
    sent: std::time::Instant,
    finished: bool,
    /// Released after the measurement is written (fields drop after `drop`).
    _slot: crate::judge_slot_load::InFlight,
}

impl RequestGuard {
    fn start(
        provider: JudgeProviderIdentity,
        slot_key: (String, String),
        multi_turn: bool,
        oauth_resend: bool,
        in_flight: u32,
        slot: crate::judge_slot_load::InFlight,
    ) -> Self {
        let state = OBSERVER.try_with(Arc::clone).ok();
        let mut detail_index = None;
        if let Some(state) = &state {
            let mut state = state.lock().unwrap_or_else(|e| e.into_inner());
            state.last_provider = Some(provider.clone());
            state.active_request = Some((provider.clone(), slot_key));
            state.cancelled_request = None;
            let observation = &mut state.observation;
            observation.outbound_post_count = observation.outbound_post_count.saturating_add(1);
            let round = SELF_CONSISTENCY_ROUND.try_with(|round| *round).unwrap_or(0);
            if round > 0 {
                observation.self_consistency_post_count =
                    observation.self_consistency_post_count.saturating_add(1);
            }
            if observation.requests.len() < MAX_REQUEST_DETAILS {
                detail_index = Some(observation.requests.len());
                // Pushed together, so measurement `i` always measures
                // request `i` (joined by sequence in the audit row).
                observation
                    .request_measurements
                    .push(JudgeRequestMeasurement {
                        sequence: observation.outbound_post_count,
                        headers_ms: None,
                        elapsed_ms: None,
                        transport_failure: None,
                        in_flight_same_slot: Some(in_flight),
                    });
                observation.requests.push(JudgeRequestObservation {
                    sequence: observation.outbound_post_count,
                    provider,
                    self_consistency_round: round,
                    multi_turn,
                    oauth_resend,
                    // If the task is dropped before headers arrive, this
                    // stays truthful; Drop records the measurement.
                    outcome: JudgeRequestOutcome::Cancelled,
                    status: None,
                });
            } else {
                observation.omitted_request_details =
                    observation.omitted_request_details.saturating_add(1);
            }
        }
        Self {
            state,
            detail_index,
            sent: std::time::Instant::now(),
            finished: false,
            _slot: slot,
        }
    }

    fn milliseconds(&self) -> u64 {
        u64::try_from(self.sent.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    /// The response headers arrived; the body is still to be read.
    fn headers(&mut self, status: u16) {
        let headers_ms = self.milliseconds();
        if let Some(state) = &self.state {
            let mut state = state.lock().unwrap_or_else(|e| e.into_inner());
            let observation = &mut state.observation;
            observation.response_observed_count =
                observation.response_observed_count.saturating_add(1);
            if let Some(index) = self.detail_index {
                if let Some(measurement) = observation.request_measurements.get_mut(index) {
                    measurement.headers_ms = Some(headers_ms);
                }
                observation.requests[index].status = Some(status);
                observation.requests[index].outcome = JudgeRequestOutcome::ResponseHeaders;
            }
        }
    }

    fn failed_before_headers(&mut self, failure: JudgeTransportFailure) {
        if let (Some(state), Some(index)) = (&self.state, self.detail_index) {
            let mut state = state.lock().unwrap_or_else(|e| e.into_inner());
            state.observation.requests[index].outcome = JudgeRequestOutcome::TransportError;
        }
        self.finish(Some(failure));
    }

    /// The body read ended: labelled only when the transport failed.
    fn body_read<T>(&mut self, read: &Result<T, crate::judge_subscription::BodyReadError>) {
        let failure = match read {
            Ok(_) => None,
            Err(error) => error.transport.as_ref().map(transport_failure),
        };
        self.finish(failure);
    }

    /// Record how the request ended, exactly once.
    fn finish(&mut self, failure: Option<JudgeTransportFailure>) {
        if std::mem::replace(&mut self.finished, true) {
            return;
        }
        let elapsed_ms = self.milliseconds();
        if let Some(state) = &self.state {
            let mut state = state.lock().unwrap_or_else(|e| e.into_inner());
            let active = state.active_request.take();
            if failure == Some(JudgeTransportFailure::Cancelled) {
                state.cancelled_request = active;
            } else {
                state.cancelled_request = None;
            }
            if let Some(index) = self.detail_index
                && let Some(measurement) = state.observation.request_measurements.get_mut(index)
            {
                measurement.elapsed_ms = Some(elapsed_ms);
                measurement.transport_failure = failure;
            }
        }
    }
}

impl Drop for RequestGuard {
    /// Dropped before the request ended: the evaluation stopped waiting.
    fn drop(&mut self) {
        self.finish(Some(JudgeTransportFailure::Cancelled));
    }
}

#[cfg(test)]
mod tests {
    use mw_core::judge_observation::{EvaluationOrigin, JudgeFailureCause, JudgeProviderFailure};

    use super::*;

    /// A row keeps at most [`MAX_PROVIDER_FAILURES`] entries, the first ones,
    /// and records none from a self-consistency round.
    #[tokio::test]
    async fn failures_are_bounded_and_only_from_the_original_round() {
        let ((), observation) = observe(EvaluationOrigin::Synthetic, async {
            for index in 0..MAX_PROVIDER_FAILURES + 4 {
                note_provider_failure(JudgeProviderFailure::new(
                    &format!("p{index}"),
                    "m",
                    JudgeFailureCause::Timeout,
                ));
            }
            SELF_CONSISTENCY_ROUND
                .scope(1, async {
                    note_providers_in_play(9);
                })
                .await;
            note_providers_in_play(2);
        })
        .await;
        assert_eq!(observation.provider_failures.len(), MAX_PROVIDER_FAILURES);
        assert_eq!(observation.provider_failures[0].provider, "p0");
        assert_eq!(
            observation.provider_failures[MAX_PROVIDER_FAILURES - 1].provider,
            format!("p{}", MAX_PROVIDER_FAILURES - 1)
        );
        assert_eq!(observation.providers_in_play, Some(2));
    }

    /// A noted error body is taken once.
    #[tokio::test]
    async fn an_error_body_is_taken_once() {
        let ((first, second), _) = observe(EvaluationOrigin::Synthetic, async {
            note_http_error_detail(Some("busy".into()));
            (take_http_error_detail(), take_http_error_detail())
        })
        .await;
        assert_eq!(first.as_deref(), Some("busy"));
        assert_eq!(second, None);
    }

    /// Antinomy #002 review defect #4: `observe_until` attributes timeout doom
    /// ONLY when an outbound HTTP request is genuinely in-flight at deadline.
    /// Cancellations during 429 backoff sleep, post-200 tool reads, or post-400
    /// auth resolution after a finished request MUST return `timed_out_slot = None`.
    #[tokio::test]
    async fn observe_until_only_blames_genuinely_in_flight_requests() {
        use std::time::Duration;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        async fn spawn_one_shot(response: &'static str) -> String {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            tokio::spawn(async move {
                if let Ok((mut socket, _)) = listener.accept().await {
                    let mut buf = [0u8; 1024];
                    let _ = socket.read(&mut buf).await;
                    let _ = socket.write_all(response.as_bytes()).await;
                    let _ = socket.shutdown().await;
                }
            });
            format!("http://{addr}/v1")
        }

        let client = reqwest::Client::builder().no_proxy().build().unwrap();

        // 1. Completed 429 -> sleeping in 429 backoff -> deadline fires => NO timed_out_slot!
        let ep_429 = spawn_one_shot(
            "HTTP/1.1 429 Too Many Requests\r\ncontent-length: 2\r\nconnection: close\r\n\r\n{}",
        )
        .await;
        let slot_429 = mw_core::config::ProviderConfig {
            name: "slot-429".into(),
            model: "m-429".into(),
            endpoint: ep_429.clone(),
            ..Default::default()
        };
        let deadline = tokio::time::Instant::now() + Duration::from_millis(120);
        let outcome = observe_until(
            EvaluationOrigin::Runtime,
            Some(deadline),
            false,
            std::time::Instant::now(),
            async {
                let req = client.post(format!("{ep_429}/chat/completions"));
                let resp = send_request(
                    &client,
                    req,
                    &slot_429,
                    JudgeTransport::ChatCompletions,
                    false,
                    false,
                )
                .await
                .unwrap();
                let _ = resp.read_error_body().await;
                std::future::pending::<()>().await;
            },
        )
        .await;
        assert!(outcome.output.is_none());
        assert_eq!(
            outcome.timed_out_slot, None,
            "cancellation during 429 sleep must not doom finished slot"
        );
        assert!(outcome.observation.provider_failures.is_empty());

        // 2. Completed 200 OK -> post-200 tool read hangs -> deadline fires => NO timed_out_slot!
        let ep_200 =
            spawn_one_shot("HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\n{}")
                .await;
        let slot_200 = mw_core::config::ProviderConfig {
            name: "slot-200".into(),
            model: "m-200".into(),
            endpoint: ep_200.clone(),
            ..Default::default()
        };
        let deadline = tokio::time::Instant::now() + Duration::from_millis(120);
        let outcome = observe_until(
            EvaluationOrigin::Runtime,
            Some(deadline),
            false,
            std::time::Instant::now(),
            async {
                let req = client.post(format!("{ep_200}/chat/completions"));
                let resp = send_request(
                    &client,
                    req,
                    &slot_200,
                    JudgeTransport::ChatCompletions,
                    true,
                    false,
                )
                .await
                .unwrap();
                let _ = resp.read_success_body(false).await;
                std::future::pending::<()>().await;
            },
        )
        .await;
        assert!(outcome.output.is_none());
        assert_eq!(
            outcome.timed_out_slot, None,
            "cancellation during post-200 tool read must not doom healthy slot"
        );
        assert!(outcome.observation.provider_failures.is_empty());

        // 3. Completed 400 -> next-slot auth resolution hangs -> deadline fires => NO timed_out_slot!
        let ep_400 = spawn_one_shot(
            "HTTP/1.1 400 Bad Request\r\ncontent-length: 2\r\nconnection: close\r\n\r\n{}",
        )
        .await;
        let slot_400 = mw_core::config::ProviderConfig {
            name: "slot-400".into(),
            model: "m-400".into(),
            endpoint: ep_400.clone(),
            ..Default::default()
        };
        let deadline = tokio::time::Instant::now() + Duration::from_millis(120);
        let outcome = observe_until(
            EvaluationOrigin::Runtime,
            Some(deadline),
            false,
            std::time::Instant::now(),
            async {
                let req = client.post(format!("{ep_400}/chat/completions"));
                let resp = send_request(
                    &client,
                    req,
                    &slot_400,
                    JudgeTransport::ChatCompletions,
                    false,
                    false,
                )
                .await
                .unwrap();
                let _ = resp.read_error_body().await;
                std::future::pending::<()>().await;
            },
        )
        .await;
        assert!(outcome.output.is_none());
        assert_eq!(
            outcome.timed_out_slot, None,
            "cancellation during post-400 auth resolution must not doom prior 400 slot"
        );
        assert!(outcome.observation.provider_failures.is_empty());

        // 4. Positive control: genuinely hanging mid-HTTP request DOES return timed_out_slot!
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hang_task = tokio::spawn(async move {
            if let Ok((socket, _)) = listener.accept().await {
                let _keep = socket;
                std::future::pending::<()>().await;
            }
        });
        let ep_hang = format!("http://{addr}/v1");
        let slot_hang = mw_core::config::ProviderConfig {
            name: "slot-hang".into(),
            model: "m-hang".into(),
            endpoint: ep_hang.clone(),
            ..Default::default()
        };
        let deadline = tokio::time::Instant::now() + Duration::from_millis(120);
        let outcome = observe_until(
            EvaluationOrigin::Runtime,
            Some(deadline),
            false,
            std::time::Instant::now(),
            async {
                let req = client.post(format!("{ep_hang}/chat/completions"));
                let _ = send_request(
                    &client,
                    req,
                    &slot_hang,
                    JudgeTransport::ChatCompletions,
                    false,
                    false,
                )
                .await;
            },
        )
        .await;
        hang_task.abort();
        assert!(outcome.output.is_none());
        assert_eq!(
            outcome.timed_out_slot,
            Some((ep_hang, "m-hang".to_string())),
            "mid-HTTP cancellation must blame the genuinely hanging slot"
        );
        assert_eq!(outcome.observation.provider_failures.len(), 1);
        assert_eq!(
            outcome.observation.provider_failures[0].cause,
            JudgeFailureCause::Timeout
        );
    }
}
