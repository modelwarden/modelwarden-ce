//! Per-evaluation, task-scoped judge transport observation. No network work,
//! payload capture or global cross-evaluation mutable state lives here.

use std::future::Future;
use std::sync::{Arc, Mutex};

use mw_core::config::ProviderConfig;
use mw_core::judge_observation::{
    EvaluationOrigin, JudgeObservation, JudgeProviderIdentity, JudgeRequestMeasurement,
    JudgeRequestObservation, JudgeRequestOutcome, JudgeTransport, JudgeTransportFailure,
};

const MAX_REQUEST_DETAILS: usize = 32;
const MAX_IDENTITY_CHARS: usize = 256;

tokio::task_local! {
    static OBSERVER: Arc<Mutex<State>>;
}

struct State {
    observation: JudgeObservation,
    last_provider: Option<JudgeProviderIdentity>,
}

pub async fn observe<F: Future>(
    origin: EvaluationOrigin,
    future: F,
) -> (F::Output, JudgeObservation) {
    let state = Arc::new(Mutex::new(State {
        observation: JudgeObservation::new(origin),
        last_provider: None,
    }));
    let output = OBSERVER.scope(Arc::clone(&state), future).await;
    let observation = state
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .observation
        .clone();
    (output, observation)
}

/// Called only after parsing an actual successful provider exchange as a verdict.
pub(crate) fn note_completed_verdict() {
    let _ = OBSERVER.try_with(|state| {
        let mut state = state.lock().unwrap_or_else(|e| e.into_inner());
        state.observation.selected_provider = state.last_provider.clone();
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
    // Counted per slot until this request ends, however it ends: for an
    // answered request, when its body has been read.
    let (in_flight, slot) =
        crate::judge_slot_load::enter(&identity.endpoint_origin, &identity.model);
    let mut guard = RequestGuard::start(identity, multi_turn, oauth_resend, in_flight, slot);
    match client.execute(request).await {
        Ok(response) => {
            guard.headers(response.status().as_u16());
            Ok(ObservedResponse { response, guard })
        }
        Err(error) => {
            guard.failed_before_headers(transport_failure(&error));
            Err(crate::judge_client::judge_transport_error(error))
        }
    }
}

/// A judge response whose headers have arrived. Its POST stays measured, and
/// counted in flight on its slot, until the body has been read to the end, the
/// read fails, or this is dropped.
pub(crate) struct ObservedResponse {
    response: reqwest::Response,
    guard: RequestGuard,
}

impl ObservedResponse {
    pub(crate) fn status(&self) -> reqwest::StatusCode {
        self.response.status()
    }

    /// [`crate::judge_subscription::read_success_body`], measured.
    pub(crate) async fn read_success_body(
        self,
        chatgpt_subscription: bool,
    ) -> Result<Vec<u8>, String> {
        let Self {
            response,
            mut guard,
        } = self;
        let read =
            crate::judge_subscription::read_success_body(response, chatgpt_subscription).await;
        guard.body_read(&read);
        read.map_err(|error| error.message)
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
            let observation = &mut state.observation;
            observation.outbound_post_count = observation.outbound_post_count.saturating_add(1);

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
        if let (Some(state), Some(index)) = (&self.state, self.detail_index) {
            let mut state = state.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(measurement) = state.observation.request_measurements.get_mut(index) {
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
