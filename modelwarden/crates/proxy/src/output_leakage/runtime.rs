//! Request-admitted history and response observation. Existing response
//! parsers own framing; this module never buffers the transport or changes it.
use super::delivery::{DeliveryJob, LeakageDelivery};
use super::{LeakageEventContext, OutputLeakageDetector, OutputLeakageScan};
use mw_core::{
    audit::InMemoryAuditStore,
    config::ModelWardenConfig,
    logging_runtime::PreparedLogging,
    types::{ProviderEntry, ProviderFormat},
};
use serde_json::{Value, json};
use std::sync::{Arc, Mutex, RwLock};

type SharedDetector = Arc<Mutex<OutputLeakageDetector>>;

/// Published under the config writer, snapped under the request's config
/// reader. A disabled or changed configuration starts a fresh generation;
/// already admitted requests retain their private old generation.
#[derive(Clone, Default)]
pub(crate) struct LeakageState(Arc<RwLock<Option<SharedDetector>>>);

impl LeakageState {
    pub(crate) fn new(config: &ModelWardenConfig) -> Self {
        let state = Self::default();
        state.apply_config(config);
        state
    }

    pub(crate) fn snapshot(&self) -> Option<SharedDetector> {
        self.0.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    pub(crate) fn apply_config(&self, config: &ModelWardenConfig) {
        let mut active = self.0.write().unwrap_or_else(|e| e.into_inner());
        if !config.enabled || !config.output_leakage.enabled {
            *active = None;
            return;
        }
        if active.as_ref().is_some_and(|detector| {
            detector.lock().unwrap_or_else(|e| e.into_inner()).config == config.output_leakage
        }) {
            return;
        }
        *active = OutputLeakageDetector::new(&config.output_leakage)
            .ok()
            .map(|detector| Arc::new(Mutex::new(detector)));
    }
}

pub(crate) struct LeakageObserver {
    scan: OutputLeakageScan,
    config: Arc<ModelWardenConfig>,
    logging: Arc<PreparedLogging>,
    audit_store: Arc<InMemoryAuditStore>,
    delivery: LeakageDelivery,
    session_id: String,
    trace_id: Option<uuid::Uuid>,
    upstream: ProviderEntry,
    scan_format: ProviderFormat,
    route_model: String,
    started: std::time::Instant,
    incomplete_reported: bool,
    /// The request's terminal identity (user04 S7), display only.
    client_identity: Option<Arc<mw_core::client_identity::ClientIdentity>>,
}

impl LeakageObserver {
    pub(crate) fn new(
        scan: OutputLeakageScan,
        state: &crate::server::AppState,
        config: &ModelWardenConfig,
        logging: Arc<PreparedLogging>,
        context: LeakageEventContext<'_>,
        protocol: crate::protocol_bridge::WireProtocol,
    ) -> Self {
        // The configured provider label can differ from the completed wire
        // family, particularly after learned-transport retries. Keep routing
        // identity intact while pinning scanning and its audit wire format to
        // the response we actually received.
        let mut upstream = context.upstream.clone();
        upstream.format = match protocol {
            crate::protocol_bridge::WireProtocol::ChatCompletions => ProviderFormat::OpenAI,
            crate::protocol_bridge::WireProtocol::Messages => ProviderFormat::Anthropic,
            crate::protocol_bridge::WireProtocol::Responses => ProviderFormat::OpenAIResponses,
        };
        let scan_format = upstream.format.clone();
        if crate::native_ollama::is_native(context.upstream) {
            upstream.format = ProviderFormat::Ollama;
        } else if crate::native_gemini::is_native(context.upstream) {
            upstream.format = ProviderFormat::Gemini;
        }
        Self {
            scan,
            scan_format,
            config: Arc::new(config.clone()),
            logging,
            audit_store: state.audit_store.clone(),
            delivery: state.leakage_delivery.clone(),
            session_id: context.session_id.into(),
            trace_id: context.trace_id.filter(|id| !id.is_nil()),
            upstream,
            route_model: context.route_model.into(),
            started: std::time::Instant::now(),
            incomplete_reported: false,
            client_identity: None,
        }
    }

    /// The request's terminal identity (user04 S7): stamped on the leakage
    /// audit row. Display only.
    pub(crate) fn with_client_identity(
        mut self,
        identity: Option<Arc<mw_core::client_identity::ClientIdentity>>,
    ) -> Self {
        self.client_identity = identity;
        self
    }

    /// Called before observing a buffered envelope, after the response boundary
    /// has validated its declared format. Routing and policy identity stay put.
    pub(crate) fn set_wire_formats(&mut self, parser: ProviderFormat, physical: ProviderFormat) {
        self.scan_format = parser;
        self.upstream.format = physical;
    }

    pub(crate) async fn observe_sse(&mut self, raw: &[u8]) {
        if let Some(event) = crate::stream_sse::parse_sse(raw)
            && let Ok(value) = serde_json::from_str::<Value>(&event.data)
        {
            self.observe_json(&value, true).await;
        }
    }

    pub(crate) async fn observe_json(&mut self, value: &Value, streaming: bool) {
        self.scan.observe_json(&self.scan_format, value, streaming);
        if self.scan.coverage_incomplete() && !self.incomplete_reported {
            self.incomplete_reported = true;
            self.component("output_leakage.coverage_incomplete", json!({
                "session_id":self.session_id, "trace_id":self.trace_id,
                "message":"Prompt leakage scan exceeded its text-channel limit; coverage is incomplete."
            }), None);
        }
        let Some(mut event) = self.scan.take_audit_event(
            LeakageEventContext {
                session_id: &self.session_id,
                trace_id: self.trace_id,
                upstream: &self.upstream,
                route_model: &self.route_model,
            },
            self.started.elapsed().as_millis().min(u64::MAX as u128) as u64,
        ) else {
            return;
        };
        event.client_identity = self
            .client_identity
            .as_deref()
            .map(|identity| Box::new(identity.clone()));
        let event = mw_core::redaction::redact_audit_event(&event, &self.config.redact_keys);
        // A leakage signal is security-relevant even though it never blocks.
        // Honor the same security-event retention preference as the pipeline.
        if self.config.audit.enabled && self.config.audit.log_denied {
            self.audit_store.record_event(event.clone());
        }
        self.component(
            "output_leakage.detected",
            json!({
                "event_id":event.event_id, "session_id":event.session_id,
                "trace_id":event.trace_id, "provider":event.upstream_provider_name,
                "model":event.upstream_model, "route_model":event.route_model,
                "token_prefix":event.tool_args_redacted.get("token_prefix"),
                "scan_incomplete":event.tool_args_redacted.get("scan_incomplete"),
                "message":"The model reflected a private verification token. Output was allowed."
            }),
            Some(event),
        );
    }

    fn component(
        &self,
        kind: &'static str,
        data: Value,
        audit: Option<mw_core::types::AuditEvent>,
    ) {
        self.delivery.submit(DeliveryJob {
            config: self.config.clone(),
            logging: self.logging.clone(),
            kind,
            data,
            audit,
        });
    }
}
