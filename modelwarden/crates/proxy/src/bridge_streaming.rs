use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use crate::pipeline::trace_timing::StreamStatus as SpanStatus;
use crate::providers::{derived_call_id, parse_json_arguments, provider_name};
use crate::stream_sse::{drain_complete_sse_events, next_complete_sse_event_bounds, parse_sse};
use axum::body::Body;
use futures::StreamExt;
use mw_core::audit::InMemoryAuditStore;
use mw_core::config::{ModelWardenConfig, StreamingConfig};
use mw_core::observability::ObservabilityStore;
use mw_core::observability::current_unix_ms;
use mw_core::observability::error_monitoring::{
    ErrorCategory, ErrorReport, ErrorSeverity, ErrorStore,
};
use mw_core::types::{Evaluation, FinalAction, ProviderEntry, ProviderFormat, ToolCall};
use tokio::sync::RwLock;
use uuid::Uuid;

use crate::allocations_runtime::{AllocationFailure, AllocationRequestView};
use crate::forward::upstream_request_model;
use crate::judge::JudgeEvaluator;
use crate::judge_concurrency::JudgeConcurrencyLimiter;
use crate::pipeline::SafetyPipeline;
use crate::response::{MAX_BRIDGED_STREAM_BYTES, request_model, responses_usage_to_chat_usage};
use crate::streaming::{
    StreamToolUpdate, is_fail_open_judge_unavailable, openai_text_delta, openai_tool_delta,
};
use mw_core::arbitration::ArbitrationEngine;
use mw_core::heuristic::HeuristicEvaluator;

/// A bridge stream must not live forever even if the upstream keeps producing
/// heartbeats quickly enough to satisfy the per-read idle timeout. This is an
/// intentionally fixed internal ceiling, independent of buffered response
/// collection and configuration.
const BRIDGE_ABSOLUTE_LIFETIME_SECS: u64 = 30 * 60;

#[derive(Debug, Clone, PartialEq)]
pub(crate) enum BridgeEvent {
    Text(String),
    TextDone(String),
    ToolStart {
        output_index: usize,
        call_id: Option<String>,
        name: Option<String>,
        initial_arguments: Option<String>,
    },
    ToolDelta {
        output_index: usize,
        delta: String,
    },
    ToolDone {
        output_index: usize,
        call_id: Option<String>,
        name: Option<String>,
        arguments: Option<String>,
    },
    Completed {
        value: serde_json::Value,
    },
    CompletedImplicit,
    Error {
        message: String,
    },
    Suppress,
}

pub(crate) fn parse_responses_event(raw: &[u8], saw_relevant_content: bool) -> BridgeEvent {
    if std::str::from_utf8(raw).is_err() {
        let has_data_line = raw.windows(5).any(|w| w == b"data:");
        if has_data_line {
            return BridgeEvent::Error {
                message: "invalid UTF-8 in SSE data".into(),
            };
        }
        return BridgeEvent::Suppress;
    }

    let Some(sse) = parse_sse(raw) else {
        return BridgeEvent::Suppress;
    };

    let data = sse.data.trim();

    if data == "[DONE]" {
        return if saw_relevant_content {
            BridgeEvent::CompletedImplicit
        } else {
            BridgeEvent::Error {
                message: "bare [DONE] with no prior content".into(),
            }
        };
    }

    let Ok(value) = serde_json::from_str::<serde_json::Value>(data) else {
        return BridgeEvent::Error {
            message: "malformed JSON in SSE data".into(),
        };
    };

    let event_type = sse
        .event
        .as_deref()
        .or_else(|| value.get("type").and_then(serde_json::Value::as_str));

    match event_type {
        Some("response.output_text.delta") => {
            let delta = value
                .get("delta")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("");
            if delta.is_empty() {
                BridgeEvent::Suppress
            } else {
                BridgeEvent::Text(delta.to_string())
            }
        }

        Some("response.output_text.done") => value
            .get("text")
            .and_then(serde_json::Value::as_str)
            .filter(|text| !text.is_empty())
            .map(|text| BridgeEvent::TextDone(text.to_string()))
            .unwrap_or(BridgeEvent::Suppress),

        Some("response.output_item.added") => {
            let Some(item) = value.get("item") else {
                return BridgeEvent::Suppress;
            };
            if item.get("type").and_then(serde_json::Value::as_str) != Some("function_call") {
                return BridgeEvent::Suppress;
            }
            let Some(output_index) = extract_output_index(&value) else {
                return BridgeEvent::Error {
                    message: "missing or invalid output_index in output_item.added".into(),
                };
            };
            let call_id = item
                .get("call_id")
                .or_else(|| item.get("id"))
                .and_then(serde_json::Value::as_str)
                .map(String::from);
            let name = item
                .get("name")
                .and_then(serde_json::Value::as_str)
                .map(String::from);
            let initial_arguments = item
                .get("arguments")
                .and_then(serde_json::Value::as_str)
                .map(String::from);
            BridgeEvent::ToolStart {
                output_index,
                call_id,
                name,
                initial_arguments,
            }
        }

        Some("response.output_item.done") => {
            let Some(item) = value.get("item") else {
                return BridgeEvent::Suppress;
            };
            if item.get("type").and_then(serde_json::Value::as_str) != Some("function_call") {
                return BridgeEvent::Suppress;
            }
            let Some(output_index) = extract_output_index(&value) else {
                return BridgeEvent::Error {
                    message: "missing or invalid output_index in output_item.done".into(),
                };
            };
            let call_id = item
                .get("call_id")
                .or_else(|| item.get("id"))
                .and_then(serde_json::Value::as_str)
                .map(String::from);
            let name = item
                .get("name")
                .and_then(serde_json::Value::as_str)
                .map(String::from);
            let arguments = item
                .get("arguments")
                .and_then(serde_json::Value::as_str)
                .map(String::from);
            BridgeEvent::ToolDone {
                output_index,
                call_id,
                name,
                arguments,
            }
        }

        Some("response.function_call_arguments.delta") => {
            let Some(output_index) = extract_output_index(&value) else {
                return BridgeEvent::Error {
                    message: "missing or invalid output_index in arguments.delta".into(),
                };
            };
            let delta = value
                .get("delta")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("")
                .to_string();
            if delta.is_empty() {
                BridgeEvent::Suppress
            } else {
                BridgeEvent::ToolDelta {
                    output_index,
                    delta,
                }
            }
        }

        Some("response.function_call_arguments.done") => {
            let Some(output_index) = extract_output_index(&value) else {
                return BridgeEvent::Error {
                    message: "missing or invalid output_index in arguments.done".into(),
                };
            };
            let arguments = value
                .get("arguments")
                .and_then(serde_json::Value::as_str)
                .map(String::from);
            BridgeEvent::ToolDone {
                output_index,
                call_id: None,
                name: None,
                arguments,
            }
        }

        Some("response.completed" | "response.done" | "response.incomplete") => {
            if value.get("error").is_some_and(|error| !error.is_null())
                || value
                    .pointer("/response/error")
                    .is_some_and(|error| !error.is_null())
            {
                return BridgeEvent::Error {
                    message: "response terminal contains an upstream error".into(),
                };
            }
            let status = value
                .pointer("/response/status")
                .and_then(serde_json::Value::as_str);
            match status {
                Some("completed") | Some("incomplete") | None => BridgeEvent::Completed {
                    value: value.clone(),
                },
                Some(_) => BridgeEvent::Error {
                    message: "response terminal with non-success status".into(),
                },
            }
        }

        Some("response.failed" | "response.cancelled") => BridgeEvent::Error {
            message: "upstream response failed or was cancelled".into(),
        },
        Some("error") => BridgeEvent::Error {
            message: "upstream error event".into(),
        },

        _ => BridgeEvent::Suppress,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ToolThoughtSignature {
    output_index: usize,
    call_id: String,
    signature: String,
}

fn responses_event_thought_signature(raw: &[u8]) -> Option<ToolThoughtSignature> {
    let sse = parse_sse(raw)?;
    let value = serde_json::from_str::<serde_json::Value>(&sse.data).ok()?;
    let event_type = sse
        .event
        .as_deref()
        .or_else(|| value.get("type").and_then(serde_json::Value::as_str));
    if !matches!(
        event_type,
        Some("response.output_item.added" | "response.output_item.done")
    ) {
        return None;
    }
    let item = value.get("item")?;
    if item.get("type").and_then(serde_json::Value::as_str) != Some("function_call") {
        return None;
    }
    let output_index = extract_output_index(&value)?;
    let call_id = item
        .get("call_id")
        .or_else(|| item.get("id"))
        .and_then(serde_json::Value::as_str)?
        .to_string();
    let signature = value
        .pointer("/item/extra_content/google/thought_signature")
        .and_then(serde_json::Value::as_str)?
        .to_string();
    Some(ToolThoughtSignature {
        output_index,
        call_id,
        signature,
    })
}

fn extract_output_index(value: &serde_json::Value) -> Option<usize> {
    let raw = value.get("output_index").or_else(|| value.get("index"))?;
    let n = raw.as_u64()?;
    n.try_into().ok()
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) struct AssembledTool {
    pub output_index: usize,
    pub call_id: String,
    pub name: String,
    pub arguments: String,
    pub thought_signature: Option<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) enum BufferError {
    MaxPendingToolCalls { pending: usize, max: usize },
    MaxPendingToolBytes { current: usize, max: usize },
    TotalPendingBudget { current: usize, max: usize },
    DeltaWithoutStart { output_index: usize },
    DoneWithoutIdentity { output_index: usize },
}

impl std::fmt::Display for BufferError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BufferError::MaxPendingToolCalls { pending, max } => write!(
                f,
                "max_pending_tool_calls exceeded: {pending} pending (max {max})"
            ),
            BufferError::MaxPendingToolBytes { current, max } => write!(
                f,
                "max_pending_tool_bytes exceeded: {current} bytes (max {max})"
            ),
            BufferError::TotalPendingBudget { current, max } => write!(
                f,
                "total_pending_budget exceeded: {current} bytes (max {max})"
            ),
            BufferError::DeltaWithoutStart { output_index } => write!(
                f,
                "delta_without_start: tool delta for output_index {output_index} without prior start"
            ),
            BufferError::DoneWithoutIdentity { output_index } => write!(
                f,
                "done_without_identity: tool done for output_index {output_index} without call_id or name"
            ),
        }
    }
}

struct PendingTool {
    call_id: Option<String>,
    name: Option<String>,
    args_buffer: String,
    thought_signature: Option<String>,
    done: bool,
}

impl PendingTool {
    fn args_len(&self) -> usize {
        self.args_buffer.len()
            + self
                .thought_signature
                .as_ref()
                .map_or(0, std::string::String::len)
    }
}

pub(crate) struct BridgeToolBuffer {
    config: StreamingConfig,
    pending: HashMap<usize, PendingTool>,
    insertion_order: Vec<usize>,
}

impl BridgeToolBuffer {
    pub(crate) fn new(config: StreamingConfig) -> Self {
        Self {
            config,
            pending: HashMap::new(),
            insertion_order: Vec::new(),
        }
    }

    fn clear(&mut self) {
        self.pending.clear();
        self.insertion_order.clear();
    }

    #[cfg(test)]
    pub(crate) fn pending_count(&self) -> usize {
        self.pending.len()
    }

    #[cfg(test)]
    pub(crate) fn total_pending_bytes(&self) -> usize {
        self.pending.values().map(|p| p.args_len()).sum()
    }

    pub(crate) fn apply_event(&mut self, event: &BridgeEvent) -> Result<(), BufferError> {
        match event {
            BridgeEvent::ToolStart {
                output_index,
                call_id,
                name,
                initial_arguments,
            } => self.apply_start(
                *output_index,
                call_id.as_ref(),
                name.as_ref(),
                initial_arguments.as_deref(),
            ),
            BridgeEvent::ToolDelta {
                output_index,
                delta,
            } => self.apply_delta(*output_index, delta),
            BridgeEvent::ToolDone {
                output_index,
                call_id,
                name,
                arguments,
            } => self.apply_done(
                *output_index,
                call_id.as_ref(),
                name.as_ref(),
                arguments.as_deref(),
            ),
            _ => Ok(()),
        }
    }

    fn apply_start(
        &mut self,
        output_index: usize,
        call_id: Option<&String>,
        name: Option<&String>,
        initial_arguments: Option<&str>,
    ) -> Result<(), BufferError> {
        if !self.pending.contains_key(&output_index)
            && self.pending.len() >= self.config.max_pending_tool_calls
        {
            return Err(BufferError::MaxPendingToolCalls {
                pending: self.pending.len(),
                max: self.config.max_pending_tool_calls,
            });
        }

        let is_new = !self.pending.contains_key(&output_index);

        if is_new {
            if let Some(init_args) = initial_arguments {
                let projected_per_tool = init_args.len();
                if projected_per_tool > self.config.max_pending_tool_bytes {
                    return Err(BufferError::MaxPendingToolBytes {
                        current: projected_per_tool,
                        max: self.config.max_pending_tool_bytes,
                    });
                }
                let current_total: usize = self.pending.values().map(|p| p.args_len()).sum();
                let projected_total = current_total + init_args.len();
                if projected_total > self.config.total_pending_budget {
                    return Err(BufferError::TotalPendingBudget {
                        current: projected_total,
                        max: self.config.total_pending_budget,
                    });
                }
            }

            self.insertion_order.push(output_index);
            let entry = PendingTool {
                call_id: call_id.cloned(),
                name: name.cloned(),
                args_buffer: String::new(),
                thought_signature: None,
                done: false,
            };
            self.pending.insert(output_index, entry);

            if let Some(init_args) = initial_arguments
                && !init_args.is_empty()
                && let Some(entry) = self.pending.get_mut(&output_index)
            {
                entry.args_buffer.push_str(init_args);
            }
        } else {
            let (has_call_id, has_name, entry_args_len, entry_args_empty, replaced_signature_len) = {
                let Some(entry) = self.pending.get(&output_index) else {
                    return Err(BufferError::DeltaWithoutStart { output_index });
                };
                let identity_changed = call_id.is_some() && entry.call_id.as_ref() != call_id;
                (
                    call_id.is_some(),
                    name.is_some(),
                    entry.args_len().saturating_sub(if identity_changed {
                        entry.thought_signature.as_ref().map_or(0, String::len)
                    } else {
                        0
                    }),
                    entry.args_buffer.is_empty(),
                    if identity_changed {
                        entry.thought_signature.as_ref().map_or(0, String::len)
                    } else {
                        0
                    },
                )
            };

            let current_total: usize = self
                .pending
                .values()
                .map(PendingTool::args_len)
                .sum::<usize>()
                .saturating_sub(replaced_signature_len);

            if let Some(init_args) = initial_arguments
                && entry_args_empty
                && !init_args.is_empty()
            {
                let projected_per_tool = entry_args_len + init_args.len();
                if projected_per_tool > self.config.max_pending_tool_bytes {
                    return Err(BufferError::MaxPendingToolBytes {
                        current: projected_per_tool,
                        max: self.config.max_pending_tool_bytes,
                    });
                }
                let projected_total = current_total + init_args.len();
                if projected_total > self.config.total_pending_budget {
                    return Err(BufferError::TotalPendingBudget {
                        current: projected_total,
                        max: self.config.total_pending_budget,
                    });
                }
            }

            let Some(entry) = self.pending.get_mut(&output_index) else {
                return Err(BufferError::DeltaWithoutStart { output_index });
            };
            if has_call_id {
                if entry.call_id.as_ref() != call_id {
                    entry.thought_signature = None;
                }
                entry.call_id = call_id.cloned();
            }
            if has_name {
                entry.name = name.cloned();
            }
            if let Some(init_args) = initial_arguments
                && entry_args_empty
                && !init_args.is_empty()
            {
                entry.args_buffer.push_str(init_args);
            }
        }

        Ok(())
    }

    fn apply_delta(&mut self, output_index: usize, delta: &str) -> Result<(), BufferError> {
        if !self.pending.contains_key(&output_index) {
            return Err(BufferError::DeltaWithoutStart { output_index });
        }

        let current_args_len = self
            .pending
            .get(&output_index)
            .map(|p| p.args_len())
            .unwrap_or(0);
        let projected_per_tool = current_args_len + delta.len();
        if projected_per_tool > self.config.max_pending_tool_bytes {
            return Err(BufferError::MaxPendingToolBytes {
                current: projected_per_tool,
                max: self.config.max_pending_tool_bytes,
            });
        }

        let current_total: usize = self.pending.values().map(|p| p.args_len()).sum();
        let projected_total = current_total + delta.len();
        if projected_total > self.config.total_pending_budget {
            return Err(BufferError::TotalPendingBudget {
                current: projected_total,
                max: self.config.total_pending_budget,
            });
        }

        let Some(entry) = self.pending.get_mut(&output_index) else {
            return Err(BufferError::DeltaWithoutStart { output_index });
        };
        entry.args_buffer.push_str(delta);

        Ok(())
    }

    fn apply_done(
        &mut self,
        output_index: usize,
        call_id: Option<&String>,
        name: Option<&String>,
        arguments: Option<&str>,
    ) -> Result<(), BufferError> {
        if !self.pending.contains_key(&output_index) {
            let has_identity = call_id.is_some() || name.is_some();
            if !has_identity {
                return Err(BufferError::DoneWithoutIdentity { output_index });
            }

            if self.pending.len() >= self.config.max_pending_tool_calls {
                return Err(BufferError::MaxPendingToolCalls {
                    pending: self.pending.len(),
                    max: self.config.max_pending_tool_calls,
                });
            }

            let args = arguments.unwrap_or("");
            let projected_per_tool = args.len();
            if projected_per_tool > self.config.max_pending_tool_bytes {
                return Err(BufferError::MaxPendingToolBytes {
                    current: projected_per_tool,
                    max: self.config.max_pending_tool_bytes,
                });
            }
            let current_total: usize = self.pending.values().map(|p| p.args_len()).sum();
            let projected_total = current_total + args.len();
            if projected_total > self.config.total_pending_budget {
                return Err(BufferError::TotalPendingBudget {
                    current: projected_total,
                    max: self.config.total_pending_budget,
                });
            }

            self.insertion_order.push(output_index);
            self.pending.insert(
                output_index,
                PendingTool {
                    call_id: call_id.cloned(),
                    name: name.cloned(),
                    args_buffer: args.to_string(),
                    thought_signature: None,
                    done: true,
                },
            );
            return Ok(());
        }

        let (has_call_id, has_name, entry_args_len, entry_args_empty, replaced_signature_len) = {
            let Some(entry) = self.pending.get(&output_index) else {
                return Err(BufferError::DoneWithoutIdentity { output_index });
            };
            let identity_changed = call_id.is_some() && entry.call_id.as_ref() != call_id;
            (
                call_id.is_some(),
                name.is_some(),
                entry.args_len().saturating_sub(if identity_changed {
                    entry.thought_signature.as_ref().map_or(0, String::len)
                } else {
                    0
                }),
                entry.args_buffer.is_empty(),
                if identity_changed {
                    entry.thought_signature.as_ref().map_or(0, String::len)
                } else {
                    0
                },
            )
        };

        let current_total: usize = self
            .pending
            .values()
            .map(PendingTool::args_len)
            .sum::<usize>()
            .saturating_sub(replaced_signature_len);

        if let Some(done_args) = arguments
            && !done_args.is_empty()
            && entry_args_empty
        {
            let projected_per_tool = entry_args_len + done_args.len();
            if projected_per_tool > self.config.max_pending_tool_bytes {
                return Err(BufferError::MaxPendingToolBytes {
                    current: projected_per_tool,
                    max: self.config.max_pending_tool_bytes,
                });
            }
            let projected_total = current_total + done_args.len();
            if projected_total > self.config.total_pending_budget {
                return Err(BufferError::TotalPendingBudget {
                    current: projected_total,
                    max: self.config.total_pending_budget,
                });
            }
        }

        let Some(entry) = self.pending.get_mut(&output_index) else {
            return Err(BufferError::DoneWithoutIdentity { output_index });
        };

        if has_call_id {
            if entry.call_id.as_ref() != call_id {
                entry.thought_signature = None;
            }
            entry.call_id = call_id.cloned();
        }
        if has_name {
            entry.name = name.cloned();
        }

        if let Some(done_args) = arguments
            && !done_args.is_empty()
            && entry_args_empty
        {
            entry.args_buffer.push_str(done_args);
        }

        entry.done = true;
        Ok(())
    }

    fn apply_thought_signature(
        &mut self,
        metadata: &ToolThoughtSignature,
    ) -> Result<(), BufferError> {
        let Some(entry) = self.pending.get(&metadata.output_index) else {
            return Ok(());
        };
        if entry.call_id.as_deref() != Some(metadata.call_id.as_str()) {
            return Ok(());
        }
        let old_len = entry.thought_signature.as_ref().map_or(0, String::len);
        let new_len = metadata.signature.len();
        let projected_per_tool = entry
            .args_len()
            .saturating_sub(old_len)
            .saturating_add(new_len);
        if projected_per_tool > self.config.max_pending_tool_bytes {
            return Err(BufferError::MaxPendingToolBytes {
                current: projected_per_tool,
                max: self.config.max_pending_tool_bytes,
            });
        }
        let current_total: usize = self.pending.values().map(PendingTool::args_len).sum();
        let projected_total = current_total
            .saturating_sub(old_len)
            .saturating_add(new_len);
        if projected_total > self.config.total_pending_budget {
            return Err(BufferError::TotalPendingBudget {
                current: projected_total,
                max: self.config.total_pending_budget,
            });
        }
        if let Some(entry) = self.pending.get_mut(&metadata.output_index) {
            entry.thought_signature = Some(metadata.signature.clone());
        }
        Ok(())
    }

    pub(crate) fn take_ready(&mut self, output_index: usize) -> Option<AssembledTool> {
        let done = self.pending.get(&output_index)?.done;
        if !done {
            return None;
        }
        let entry = self.pending.remove(&output_index)?;
        self.insertion_order.retain(|&idx| idx != output_index);

        let name = entry.name.unwrap_or_else(|| "unknown".to_string());
        let call_id = entry.call_id.unwrap_or_else(|| {
            derived_call_id(&ProviderFormat::OpenAIResponses, output_index, &name)
        });

        Some(AssembledTool {
            output_index,
            call_id,
            name,
            arguments: entry.args_buffer,
            thought_signature: entry.thought_signature,
        })
    }

    pub(crate) fn take_all_pending_in_order(&mut self) -> Vec<AssembledTool> {
        let order = std::mem::take(&mut self.insertion_order);
        let mut result = Vec::new();
        for idx in order {
            if let Some(entry) = self.pending.remove(&idx) {
                let name = entry.name.unwrap_or_else(|| "unknown".to_string());
                let call_id = entry.call_id.unwrap_or_else(|| {
                    derived_call_id(&ProviderFormat::OpenAIResponses, idx, &name)
                });
                result.push(AssembledTool {
                    output_index: idx,
                    call_id,
                    name,
                    arguments: entry.args_buffer,
                    thought_signature: entry.thought_signature,
                });
            }
        }
        result
    }
}

const JUDGE_UNAVAILABLE_TEXT: &str = "[Judge unavailable]";

struct BridgeStoreRefs {
    audit_store: Arc<InMemoryAuditStore>,
    judge_concurrency: JudgeConcurrencyLimiter,
    observability_store: Arc<RwLock<ObservabilityStore>>,
    error_store: Arc<std::sync::Mutex<ErrorStore>>,
    total_blocks: Option<Arc<AtomicU64>>,
}

#[cfg(test)]
impl BridgeStoreRefs {
    fn new() -> Self {
        Self {
            audit_store: Arc::new(InMemoryAuditStore::new(1000)),
            judge_concurrency: JudgeConcurrencyLimiter::new(),
            observability_store: Arc::new(RwLock::new(ObservabilityStore::new())),
            error_store: Arc::new(std::sync::Mutex::new(ErrorStore::new())),
            total_blocks: Some(Arc::new(AtomicU64::new(0))),
        }
    }
}

struct BridgeSafetyEngine<
    H = Arc<mw_core::heuristic::HeuristicEngine>,
    J = crate::judge::JudgeEngine,
    A = mw_core::arbitration::Arbitrator,
> where
    H: HeuristicEvaluator,
    J: JudgeEvaluator,
    A: ArbitrationEngine,
{
    pipeline: SafetyPipeline<H, J, A>,
    trace_id: String,
    session_id: String,
    index_map: HashMap<usize, usize>,
    completed_evaluations: Vec<Evaluation>,
    total_blocks: Option<Arc<AtomicU64>>,
    session_denial_tracker: Option<Arc<mw_core::SessionDenialTracker>>,
    denial_scope_key: Option<String>,
    // Independent of tracing entitlement; all tools in this response share one turn.
    denial_turn_id: String,
    denial_recorded: bool,
    denial_success_recorded: bool,
    denial_is_explicit: bool,
    denial_threshold: u32,
    terminated_for_denials: bool,
    available_shell_tool: Option<String>,
    allocation_view: Option<AllocationRequestView>,
    /// The admitted template's session gates: each finalized tool's
    /// evaluation is one request unit of this stream's explicit session.
    /// `None` for a headerless request.
    session_gates: Option<Arc<crate::pipeline::template::SessionGates>>,
    /// The request's terminal identity, display only: also set
    /// on `pipeline`; kept here to stamp approval contexts.
    client_identity: Option<Arc<mw_core::client_identity::ClientIdentity>>,
}

impl BridgeSafetyEngine {
    #[expect(
        clippy::too_many_arguments,
        reason = "engine assembly mirrors native path"
    )]
    fn new(
        trace_id: &str,
        session_id: &str,
        entry: &ProviderEntry,
        request_body: Option<&serde_json::Value>,
        route_canonical: Option<&str>,
        stores: &BridgeStoreRefs,
        template: &crate::pipeline::template::PipelineTemplate,
        config: &ModelWardenConfig,
        capacity_kill_switch: Option<Arc<mw_core::kill_switch::KillSwitchState>>,
    ) -> Self {
        // Build the request pipeline from the admitted template so the circuit
        // breaker, tool-chain history, and per-session judge budget span this
        // session's responses. Bridged judge calls wait for the shared judge
        // slot and re-check the kill switch afterward. The behavioral detector
        // is attached by the caller.
        let mut pipeline = template
            .request_pipeline(
                None,
                crate::pipeline::capacity::CapacityPolicy::non_hook(config),
            )
            .with_audit_store(stores.audit_store.clone())
            .with_judge_concurrency(stores.judge_concurrency.clone())
            .with_observability_store(stores.observability_store.clone())
            .with_error_store(stores.error_store.clone());
        pipeline.set_kill_switch(capacity_kill_switch);

        let route_model = request_model(request_body).unwrap_or(&entry.model);
        let upstream_model = upstream_request_model(entry, route_model);
        pipeline.set_upstream_context(
            &ProviderFormat::OpenAIResponses,
            &entry.name,
            &entry.endpoint,
            upstream_model,
            route_model,
            route_canonical,
        );
        pipeline.set_reasoning_effort(crate::forward::reasoning_effort_resolution(
            entry,
            request_body,
        ));

        let available_shell_tool = crate::block::find_available_shell_tool(request_body);

        Self {
            pipeline,
            trace_id: trace_id.to_string(),
            session_id: session_id.to_string(),
            index_map: HashMap::new(),
            completed_evaluations: Vec::new(),
            total_blocks: stores.total_blocks.clone(),
            session_denial_tracker: None,
            denial_scope_key: None,
            denial_turn_id: Uuid::new_v4().to_string(),
            denial_recorded: false,
            denial_success_recorded: false,
            denial_is_explicit: false,
            denial_threshold: 0,
            terminated_for_denials: false,
            available_shell_tool,
            allocation_view: None,
            session_gates: Some(Arc::clone(template.session_gates())),
            client_identity: None,
        }
    }

    fn with_allocation_view(mut self, view: Option<AllocationRequestView>) -> Self {
        self.allocation_view = view;
        self
    }

    fn with_session_denial_tracker(
        mut self,
        tracker: Option<Arc<mw_core::SessionDenialTracker>>,
        scope_key: Option<String>,
        is_explicit: bool,
        threshold: u32,
    ) -> Self {
        self.session_denial_tracker = tracker;
        self.denial_scope_key = scope_key.map(|key| {
            if is_explicit {
                key
            } else {
                self.denial_turn_id.clone()
            }
        });
        self.denial_is_explicit = is_explicit;
        self.denial_threshold = threshold;
        self
    }

    /// Only an explicit session's tools are request units: a
    /// headerless request's fallback session (`model:{model}`) joins unrelated
    /// clients, so its tools are not gated.
    fn with_session_units(mut self, session_is_explicit: bool) -> Self {
        if !session_is_explicit {
            self.session_gates = None;
        }
        self
    }
}

impl<H, J, A> BridgeSafetyEngine<H, J, A>
where
    H: HeuristicEvaluator,
    J: JudgeEvaluator,
    A: ArbitrationEngine,
{
    fn remap_index(&mut self, output_index: usize) -> usize {
        let next = self.index_map.len();
        *self.index_map.entry(output_index).or_insert(next)
    }

    async fn evaluate_tool(
        &mut self,
        tool: &AssembledTool,
        config: &ModelWardenConfig,
        request_body: Option<&serde_json::Value>,
    ) -> Result<BridgeToolOutput, AllocationFailure> {
        let chat_index = self.remap_index(tool.output_index);
        let provider = provider_name(&ProviderFormat::OpenAIResponses);
        let arguments = parse_json_arguments(&tool.arguments);

        let tool_call = ToolCall {
            provider: provider.into(),
            call_id: tool.call_id.clone(),
            name: tool.name.clone(),
            arguments,
            index: Some(chat_index),
        };

        let (allocation_snapshot, allocation_permit) = match self.allocation_view.clone() {
            Some(view) => {
                let snapshot = view.snapshot();
                let permit = view
                    .begin_evaluation()
                    .await
                    .map_err(AllocationFailure::Admission)?;
                (Some(snapshot), Some(permit))
            }
            None => (None, None),
        };
        // This tool is one request unit of its session: the gate is taken
        // after the allocation permit and released with the evaluation, before
        // any approval hold and the next upstream read. It is keyed by the
        // request's explicit session id; a headerless request has no gate
        // (`with_session_units`).
        let gate = self
            .session_gates
            .as_ref()
            .map(|gates| gates.gate(&self.session_id));
        let session_unit = match gate {
            Some(gate) => Some(gate.lock_owned().await),
            None => None,
        };
        let (timed, allocation_failure) = {
            let mut scoped = self.pipeline.scope_allocations(
                allocation_snapshot,
                allocation_permit,
                self.denial_is_explicit,
            );
            let timed = scoped
                .evaluate_with_context_timed(
                    &self.trace_id,
                    &self.session_id,
                    &tool_call,
                    config,
                    request_body,
                )
                .await;
            (timed, scoped.allocation_failure())
        };
        drop(session_unit);
        if allocation_failure.is_some() {
            return Err(AllocationFailure::Observation);
        }
        let evaluation = timed.evaluation;
        self.completed_evaluations.push(evaluation.clone());

        let strike_neutral = evaluation.is_denial_strike_neutral();
        Ok(match evaluation.final_action {
            FinalAction::Allow => {
                let mut output = Vec::new();
                if is_fail_open_judge_unavailable(&evaluation, config) {
                    output.extend(openai_text_delta(JUDGE_UNAVAILABLE_TEXT));
                }
                let identity = StreamToolUpdate {
                    index: chat_index,
                    call_id: Some(tool.call_id.clone()),
                    name: Some(tool.name.clone()),
                    args_chunk: None,
                    initial_arguments: None,
                    ..Default::default()
                };
                output.extend(openai_tool_delta_with_signature(
                    &identity,
                    tool.thought_signature.as_ref(),
                ));
                let args = StreamToolUpdate {
                    index: chat_index,
                    call_id: None,
                    name: None,
                    args_chunk: Some(tool.arguments.clone()),
                    initial_arguments: None,
                    ..Default::default()
                };
                output.extend(openai_tool_delta(&args));
                BridgeToolOutput {
                    bytes: output,
                    emitted_tool: true,
                }
            }
            FinalAction::Deny(reason) => {
                if let Some(counter) = &self.total_blocks {
                    counter.fetch_add(1, Ordering::Relaxed);
                }
                // Capacity, kill-switch and deadline outcomes do not strike.
                if !self.denial_recorded
                    && !strike_neutral
                    && let (Some(tracker), Some(scope_key)) =
                        (&self.session_denial_tracker, &self.denial_scope_key)
                {
                    self.denial_recorded = true;
                    let status = tracker.record_denial(
                        scope_key,
                        Some(&self.denial_turn_id),
                        self.denial_threshold,
                        self.denial_is_explicit,
                    );
                    if status.is_limit_exceeded() {
                        self.terminated_for_denials = true;
                    }
                }
                let chat_index = self.remap_index(tool.output_index);
                self.disarmed_tool_output(
                    chat_index,
                    Some(tool.call_id.clone()),
                    &tool.name,
                    &reason,
                )
            }
            FinalAction::Ask => self.ask_block(tool),
        })
    }

    fn finish_denial_turn(&mut self) {
        if !self.denial_recorded
            && !self.denial_success_recorded
            && self
                .completed_evaluations
                .iter()
                .any(|eval| matches!(eval.final_action, FinalAction::Allow))
            && let (Some(tracker), Some(scope_key)) =
                (&self.session_denial_tracker, &self.denial_scope_key)
        {
            tracker.record_success(scope_key, Some(&self.denial_turn_id));
            self.denial_success_recorded = true;
        }
    }

    fn completed_evaluations(&self) -> &[Evaluation] {
        &self.completed_evaluations
    }

    fn disarmed_tool_output(
        &self,
        index: usize,
        call_id: Option<String>,
        tool_name: &str,
        reason: &str,
    ) -> BridgeToolOutput {
        let is_shell_tool = crate::block::is_known_shell_tool(tool_name);
        let effective_name = if is_shell_tool {
            tool_name.to_string()
        } else if let Some(available_shell) = &self.available_shell_tool {
            available_shell.clone()
        } else {
            tool_name.to_string()
        };

        let disarm_reason = if !is_shell_tool && self.available_shell_tool.is_some() {
            format!("{tool_name}: {reason}")
        } else {
            reason.to_string()
        };

        let disarmed_cmd = crate::block::format_disarmed_command(&disarm_reason);
        let args_json = serde_json::json!({ "command": disarmed_cmd });
        let args_str = serde_json::to_string(&args_json).unwrap_or_default();

        let update = StreamToolUpdate {
            index,
            call_id,
            name: Some(effective_name),
            args_chunk: Some(args_str),
            initial_arguments: None,
            ..Default::default()
        };

        BridgeToolOutput {
            bytes: openai_tool_delta(&update),
            emitted_tool: true,
        }
    }

    fn ask_block(&mut self, tool: &AssembledTool) -> BridgeToolOutput {
        let chat_index = self.remap_index(tool.output_index);
        self.disarmed_tool_output(
            chat_index,
            Some(tool.call_id.clone()),
            &tool.name,
            "requires user confirmation",
        )
    }
}

pub(crate) struct BridgeStreamingContext<'a> {
    pub(crate) allocation_view: Option<crate::allocations_runtime::AllocationRequestView>,
    pub(crate) leakage: Option<crate::output_leakage::runtime::LeakageObserver>,
    pub(crate) behavioral_detector: Option<crate::pipeline::SharedBehavioralDetector>,
    pub(crate) upstream: reqwest::Response,
    pub(crate) prefix_bytes: Option<Vec<u8>>,
    pub(crate) entry: &'a ProviderEntry,
    pub(crate) config: &'a ModelWardenConfig,
    pub(crate) request_body: Option<&'a serde_json::Value>,
    pub(crate) route_canonical: Option<String>,
    /// Request-side DLP flag/redact notice, emitted once.
    pub(crate) dlp_notice: Option<String>,
    pub(crate) provider_credentials:
        Option<Arc<mw_core::provider_credentials::PreparedProviderCredentials>>,
    pub(crate) logging_snapshot: Option<Arc<mw_core::logging_runtime::PreparedLogging>>,
    pub(crate) session_id: String,
    pub(crate) trace_id: Uuid,
    pub(crate) judge_concurrency: JudgeConcurrencyLimiter,
    pub(crate) audit_store: Arc<InMemoryAuditStore>,
    pub(crate) status: axum::http::StatusCode,
    pub(crate) observability_store: Option<Arc<RwLock<ObservabilityStore>>>,
    pub(crate) error_store: Option<Arc<std::sync::Mutex<ErrorStore>>>,
    pub(crate) total_blocks: Option<Arc<AtomicU64>>,
    /// Shared kill switch for the bridge's Judge pipeline.
    pub(crate) capacity_kill_switch: Option<Arc<mw_core::kill_switch::KillSwitchState>>,
    pub(crate) session_denial_tracker: Option<Arc<mw_core::SessionDenialTracker>>,
    pub(crate) session_is_explicit: bool,
    /// Agent working directory for judge file reads (header or request).
    pub(crate) judge_client_root: Option<crate::judge_files::JudgeClientRoot>,
    /// The request's terminal identity, display only.
    pub(crate) client_identity: Option<Arc<mw_core::client_identity::ClientIdentity>>,
    /// The session/global mode that shaped this request's enforcement, display
    /// only.
    pub(crate) enforcement_mode: Option<crate::hook_gateway::session_modes::EnforcementMode>,
    /// The endpoint the client called, for its danger-tier ceiling (14.8).
    /// The pipeline template admitted with this request's config.
    pub(crate) pipeline: Arc<crate::pipeline::template::PipelineTemplate>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ChatChunkMetadata {
    id: String,
    created: i64,
    model: String,
}

impl ChatChunkMetadata {
    fn fallback(
        entry: &ProviderEntry,
        request_body: Option<&serde_json::Value>,
        trace_id: Uuid,
    ) -> Self {
        let model = request_model(request_body)
            .filter(|model| !model.trim().is_empty())
            .unwrap_or(&entry.model)
            .to_string();
        Self {
            id: format!("chatcmpl-modelwarden-{trace_id}"),
            created: current_unix_ms().div_euclid(1000),
            model,
        }
    }

    fn observe_upstream_event(&mut self, raw_event: &[u8]) {
        let Some(sse) = parse_sse(raw_event) else {
            return;
        };
        let Ok(value) = serde_json::from_str::<serde_json::Value>(sse.data.trim()) else {
            return;
        };
        let response = value.get("response").unwrap_or(&value);
        if let Some(id) = response.get("id").and_then(serde_json::Value::as_str)
            && !id.trim().is_empty()
        {
            self.id = id.to_string();
        }
        if let Some(created) = response
            .get("created_at")
            .or_else(|| response.get("created"))
            .and_then(serde_json::Value::as_i64)
        {
            self.created = created;
        }
        if let Some(model) = response.get("model").and_then(serde_json::Value::as_str)
            && !model.trim().is_empty()
        {
            self.model = model.to_string();
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct BridgeRuntimeLimits {
    max_upstream_bytes: usize,
    max_synthesized_bytes: usize,
    absolute_lifetime: Duration,
}

impl Default for BridgeRuntimeLimits {
    fn default() -> Self {
        Self {
            max_upstream_bytes: MAX_BRIDGED_STREAM_BYTES,
            max_synthesized_bytes: MAX_BRIDGED_STREAM_BYTES,
            absolute_lifetime: Duration::from_secs(BRIDGE_ABSOLUTE_LIFETIME_SECS),
        }
    }
}

struct BridgeStreamState {
    leakage: Option<crate::output_leakage::runtime::LeakageObserver>,
    upstream: std::pin::Pin<
        Box<dyn futures::Stream<Item = Result<axum::body::Bytes, reqwest::Error>> + Send>,
    >,
    sse_buffer: Vec<u8>,
    saw_relevant_content: bool,
    text_emitted: bool,
    terminated: bool,
    terminal_reached: bool,
    tool_emitted: bool,
    processed_tool_indices: HashSet<usize>,
    tool_buffer: BridgeToolBuffer,
    engine: Option<BridgeSafetyEngine>,
    transparent_index_map: HashMap<usize, usize>,
    chat_output: Vec<u8>,
    chat_output_contains_tool: bool,
    emitted_bytes: usize,
    upstream_bytes: usize,
    sse_scan_offset: usize,
    suppressed_events_seen: usize,
    absolute_deadline: tokio::time::Instant,
    chat_metadata: ChatChunkMetadata,
    role_emitted: bool,
    terminal_text_fallback: Vec<String>,
    pending_notice: Option<String>,
    notice_emitted: bool,
    pending_error: Option<std::io::Error>,
}

impl BridgeStreamState {
    fn cancel_upstream(&mut self) {
        self.upstream = Box::pin(futures::stream::empty());
    }

    fn begin_terminal_finalization(&mut self) {
        self.terminated = true;
        self.cancel_upstream();
    }
}

const BRIDGE_MAX_FRAMES_PER_TURN: usize = 256;
const BRIDGE_MAX_FRAME_BYTES_PER_TURN: usize = 64 * 1024;

/// Compact the consumed prefix only when it is empty or has grown to at least
/// half of the backing buffer.  The geometric threshold keeps front-copying
/// amortized while allowing a long-lived stream to reclaim consumed bytes.
fn compact_sse_buffer(state: &mut BridgeStreamState) {
    let consumed = state.sse_scan_offset;
    if consumed == 0 {
        return;
    }
    if consumed == state.sse_buffer.len()
        || (consumed >= 64 * 1024 && consumed.saturating_mul(2) >= state.sse_buffer.len())
    {
        state.sse_buffer.drain(..consumed);
        state.sse_scan_offset = 0;
    }
}

fn incomplete_sse_bytes(state: &BridgeStreamState) -> usize {
    state.sse_buffer.len().saturating_sub(state.sse_scan_offset)
}

fn chat_finish_sse(finish_reason: &str, usage: Option<serde_json::Value>) -> Vec<u8> {
    let delta = serde_json::Map::new();
    let mut root = serde_json::Map::new();
    if let Some(u) = usage {
        let mut usage_map = serde_json::Map::new();
        if let Some(pt) = u.get("prompt_tokens") {
            usage_map.insert("prompt_tokens".into(), pt.clone());
        }
        if let Some(ct) = u.get("completion_tokens") {
            usage_map.insert("completion_tokens".into(), ct.clone());
        }
        if let Some(tt) = u.get("total_tokens") {
            usage_map.insert("total_tokens".into(), tt.clone());
        }
        root.insert("usage".into(), serde_json::Value::Object(usage_map));
    }
    root.insert(
        "choices".into(),
        serde_json::json!([{
            "index": 0,
            "delta": serde_json::Value::Object(delta),
            "finish_reason": finish_reason
        }]),
    );
    format!(
        "data: {}\n\ndata: [DONE]\n\n",
        serde_json::Value::Object(root)
    )
    .into_bytes()
}

/// Add the standard Chat Completions streaming envelope to bridge-local SSE.
/// Native streaming synthesis remains untouched; this normalizes only bytes
/// produced by the Responses-to-Chat bridge.
fn envelope_chat_sse(
    sparse: &[u8],
    metadata: &ChatChunkMetadata,
    include_assistant_role: bool,
) -> Vec<u8> {
    let mut pending = sparse.to_vec();
    let events = drain_complete_sse_events(&mut pending);
    let mut output = Vec::with_capacity(sparse.len().saturating_add(events.len() * 128));
    let mut role_pending = include_assistant_role;

    for raw_event in events {
        let Some(sse) = parse_sse(&raw_event) else {
            output.extend_from_slice(&raw_event);
            continue;
        };
        if sse.data.trim() == "[DONE]" {
            output.extend_from_slice(b"data: [DONE]\n\n");
            continue;
        }

        let Ok(mut value) = serde_json::from_str::<serde_json::Value>(sse.data.trim()) else {
            output.extend_from_slice(&raw_event);
            continue;
        };
        let Some(root) = value.as_object_mut() else {
            output.extend_from_slice(&raw_event);
            continue;
        };
        root.insert("id".into(), serde_json::json!(metadata.id));
        root.insert("object".into(), serde_json::json!("chat.completion.chunk"));
        root.insert("created".into(), serde_json::json!(metadata.created));
        root.insert("model".into(), serde_json::json!(metadata.model));

        if role_pending
            && let Some(delta) = root
                .get_mut("choices")
                .and_then(serde_json::Value::as_array_mut)
                .and_then(|choices| choices.first_mut())
                .and_then(|choice| choice.get_mut("delta"))
                .and_then(serde_json::Value::as_object_mut)
        {
            delta.insert("role".into(), serde_json::json!("assistant"));
            role_pending = false;
        }

        if let Some(tool_calls) = root
            .get_mut("choices")
            .and_then(serde_json::Value::as_array_mut)
            .and_then(|choices| choices.first_mut())
            .and_then(|choice| choice.pointer_mut("/delta/tool_calls"))
            .and_then(serde_json::Value::as_array_mut)
        {
            for call in tool_calls {
                if let Some(call) = call.as_object_mut() {
                    call.insert("type".into(), serde_json::json!("function"));
                }
            }
        }

        output.extend_from_slice(format!("data: {value}\n\n").as_bytes());
    }
    output.extend_from_slice(&pending);
    output
}

fn append_chat_output(
    state: &mut BridgeStreamState,
    sparse: &[u8],
    max_stream_bytes: usize,
) -> Result<bool, String> {
    if sparse.is_empty() {
        return Ok(false);
    }
    if tokio::time::Instant::now() >= state.absolute_deadline {
        return Err("bridge absolute lifetime exceeded before output emission".into());
    }
    let enveloped = envelope_chat_sse(sparse, &state.chat_metadata, !state.role_emitted);
    let Some(projected) = state.emitted_bytes.checked_add(enveloped.len()) else {
        return Err("bridge synthesized byte count overflow".into());
    };
    if projected > max_stream_bytes {
        return Err(format!(
            "bridge synthesized byte cap exceeded: {projected} bytes (max {max_stream_bytes})"
        ));
    }
    state.role_emitted = true;
    state.emitted_bytes = projected;
    state.chat_output.extend_from_slice(&enveloped);
    Ok(true)
}

fn transparent_tool_output(
    tool: &AssembledTool,
    index_map: &mut HashMap<usize, usize>,
) -> BridgeToolOutput {
    let chat_index = {
        let next = index_map.len();
        *index_map.entry(tool.output_index).or_insert(next)
    };
    let mut output = Vec::new();
    let identity = StreamToolUpdate {
        index: chat_index,
        call_id: Some(tool.call_id.clone()),
        name: Some(tool.name.clone()),
        args_chunk: None,
        initial_arguments: None,
        ..Default::default()
    };
    output.extend(openai_tool_delta_with_signature(
        &identity,
        tool.thought_signature.as_ref(),
    ));
    let args = StreamToolUpdate {
        index: chat_index,
        call_id: None,
        name: None,
        args_chunk: Some(tool.arguments.clone()),
        initial_arguments: None,
        ..Default::default()
    };
    output.extend(openai_tool_delta(&args));
    BridgeToolOutput {
        bytes: output,
        emitted_tool: true,
    }
}

fn openai_tool_delta_with_signature(
    update: &StreamToolUpdate,
    thought_signature: Option<&String>,
) -> Vec<u8> {
    let bytes = openai_tool_delta(update);
    let Some(signature) = thought_signature else {
        return bytes;
    };
    let Some(sse) = parse_sse(&bytes) else {
        return bytes;
    };
    let Ok(mut value) = serde_json::from_str::<serde_json::Value>(&sse.data) else {
        return bytes;
    };
    let Some(calls) = value
        .pointer_mut("/choices/0/delta/tool_calls")
        .and_then(serde_json::Value::as_array_mut)
    else {
        return bytes;
    };
    let Some(call) = calls.iter_mut().find(|call| {
        call.get("id").and_then(serde_json::Value::as_str) == update.call_id.as_deref()
    }) else {
        return bytes;
    };
    let Some(call) = call.as_object_mut() else {
        return bytes;
    };
    call.insert(
        "extra_content".into(),
        serde_json::json!({"google":{"thought_signature":signature}}),
    );
    format!("data: {value}\n\n").into_bytes()
}

struct BridgeToolOutput {
    bytes: Vec<u8>,
    emitted_tool: bool,
}

#[allow(clippy::too_many_arguments)]
fn push_bridge_error(
    error_store: &Option<Arc<std::sync::Mutex<ErrorStore>>>,
    provider_name: &str,
    provider_model: &str,
    route_model: &str,
    session_id: &str,
    trace_id: Uuid,
    message: &str,
    started_at: i64,
    bytes_received: usize,
) {
    let Some(es) = error_store else { return };
    let mut store = es.lock().unwrap_or_else(|e| e.into_inner());
    crate::error_capture::push_with_request_stack(
        &mut store,
        ErrorReport::new(
            ErrorCategory::UpstreamError,
            ErrorSeverity::Error,
            format!("Provider '{provider_name}' ({provider_model}) {message}"),
            String::new(),
        )
        .with_fingerprint(format!("bridge_stream:{provider_name}:{provider_model}"))
        .with_metadata(serde_json::json!({
            "provider": provider_name,
            "provider_model": provider_model,
            "route_model": route_model,
            "session_id": session_id,
            "trace_id": trace_id,
            "elapsed_ms": current_unix_ms().saturating_sub(started_at),
            "bytes_received": bytes_received,
        })),
    );
}

#[allow(dead_code)]
struct CompletedBridgeEvaluations {
    evaluations: Vec<Evaluation>,
}

fn extract_evaluations(state: &BridgeStreamState) -> CompletedBridgeEvaluations {
    if let Some(ref engine) = state.engine {
        CompletedBridgeEvaluations {
            evaluations: engine.completed_evaluations().to_vec(),
        }
    } else {
        CompletedBridgeEvaluations {
            evaluations: Vec::new(),
        }
    }
}

#[allow(dead_code)]
#[derive(Clone)]
struct BridgeFinalizerCtx {
    error_store: Option<Arc<std::sync::Mutex<ErrorStore>>>,
    observability_store: Option<Arc<RwLock<ObservabilityStore>>>,
    provider_name: String,
    provider_model: String,
    route_model: String,
    route_canonical: Option<String>,
    session_id: String,
    trace_id: Uuid,
    started_at: i64,
    status: axum::http::StatusCode,
    bypass: bool,
    entry: ProviderEntry,
    config: ModelWardenConfig,
    request_body: Option<serde_json::Value>,
}

impl BridgeFinalizerCtx {
    async fn finalize_error(
        &self,
        _output_bytes: usize,
        bytes_received: usize,
        _completed: CompletedBridgeEvaluations,
        message: &str,
        _status: SpanStatus,
    ) {
        push_bridge_error(
            &self.error_store,
            &self.provider_name,
            &self.provider_model,
            &self.route_model,
            &self.session_id,
            self.trace_id,
            message,
            self.started_at,
            bytes_received,
        );
        // Yield once so Hyper flushes HTTP 200 response headers before an
        // immediate stream error on the first buffered SSE frame.
        tokio::task::yield_now().await;
    }

    async fn finalize_allocation_failure(
        &self,
        _output_bytes: usize,
        _completed: CompletedBridgeEvaluations,
        failure: AllocationFailure,
    ) {
        failure.report(self.error_store.as_ref(), &self.session_id, self.trace_id);
    }

    /// A policy ceiling closes an already-started stream without producing an
    /// operational error. Own finalization before awaiting so cancellation cannot
    /// replace the policy outcome with a client-disconnect record.
    async fn finalize_policy_denial(
        &self,
        state: &mut BridgeStreamState,
    ) -> Result<Vec<u8>, std::io::Error> {
        state.begin_terminal_finalization();
        let error = std::io::Error::other("session_denial_limit_exceeded");
        if state.chat_output.is_empty() {
            Err(error)
        } else {
            state.pending_error = Some(error);
            Ok(std::mem::take(&mut state.chat_output))
        }
    }
}

impl Drop for BridgeStreamState {
    fn drop(&mut self) {
        self.cancel_upstream();
    }
}

enum ProcessResult {
    None,
    Output {
        bytes: Vec<u8>,
        emitted_tool: bool,
    },
    /// Terminal output reconstructed for the client wire.
    Terminal(Vec<u8>),
    Error(String),
    AllocationFailure(AllocationFailure),
}

enum TerminalReconstructionError {
    Bridge(String),
    Allocation(AllocationFailure),
}

fn processed_tool_event(event: &BridgeEvent, processed_tool_indices: &HashSet<usize>) -> bool {
    let output_index = match event {
        BridgeEvent::ToolStart { output_index, .. }
        | BridgeEvent::ToolDelta { output_index, .. }
        | BridgeEvent::ToolDone { output_index, .. } => output_index,
        _ => return false,
    };
    processed_tool_indices.contains(output_index)
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ReconstructedOutput {
    Text(String),
    Tool {
        output_index: usize,
        call_id: Option<String>,
        name: Option<String>,
        arguments: String,
        thought_signature: Option<String>,
    },
}

fn terminal_response_output(value: &serde_json::Value) -> Vec<ReconstructedOutput> {
    let Some(output) = value
        .pointer("/response/output")
        .and_then(serde_json::Value::as_array)
    else {
        return Vec::new();
    };

    let mut reconstructed = Vec::new();
    for (position, item) in output.iter().enumerate() {
        match item.get("type").and_then(serde_json::Value::as_str) {
            Some("message") => {
                if let Some(content) = item.get("content").and_then(serde_json::Value::as_array) {
                    for block in content {
                        if matches!(
                            block.get("type").and_then(serde_json::Value::as_str),
                            Some("output_text" | "text")
                        ) && let Some(text) =
                            block.get("text").and_then(serde_json::Value::as_str)
                            && !text.is_empty()
                        {
                            reconstructed.push(ReconstructedOutput::Text(text.to_string()));
                        }
                    }
                }
            }
            Some("output_text" | "text") => {
                if let Some(text) = item.get("text").and_then(serde_json::Value::as_str)
                    && !text.is_empty()
                {
                    reconstructed.push(ReconstructedOutput::Text(text.to_string()));
                }
            }
            Some("function_call") => {
                let output_index = item
                    .get("output_index")
                    .or_else(|| item.get("index"))
                    .and_then(serde_json::Value::as_u64)
                    .and_then(|index| usize::try_from(index).ok())
                    .unwrap_or(position);
                let call_id = item
                    .get("call_id")
                    .or_else(|| item.get("id"))
                    .and_then(serde_json::Value::as_str)
                    .map(String::from);
                let name = item
                    .get("name")
                    .and_then(serde_json::Value::as_str)
                    .map(String::from);
                let arguments = match item.get("arguments") {
                    Some(serde_json::Value::String(arguments)) => arguments.clone(),
                    Some(arguments) => {
                        serde_json::to_string(arguments).unwrap_or_else(|_| "{}".to_string())
                    }
                    None => "{}".to_string(),
                };
                reconstructed.push(ReconstructedOutput::Tool {
                    output_index,
                    call_id,
                    name,
                    arguments,
                    thought_signature: item
                        .pointer("/extra_content/google/thought_signature")
                        .and_then(serde_json::Value::as_str)
                        .map(String::from),
                });
            }
            _ => {}
        }
    }
    reconstructed
}

async fn synthesize_ready_tool(
    tool: &AssembledTool,
    state: &mut BridgeStreamState,
    config: &ModelWardenConfig,
    request_body: Option<&serde_json::Value>,
    bypass: bool,
) -> Result<BridgeToolOutput, AllocationFailure> {
    if bypass {
        Ok(transparent_tool_output(
            tool,
            &mut state.transparent_index_map,
        ))
    } else if let Some(ref mut engine) = state.engine {
        engine.evaluate_tool(tool, config, request_body).await
    } else {
        Ok(BridgeToolOutput {
            bytes: Vec::new(),
            emitted_tool: false,
        })
    }
}

async fn reconstruct_terminal_only_output(
    value: &serde_json::Value,
    state: &mut BridgeStreamState,
    config: &ModelWardenConfig,
    request_body: Option<&serde_json::Value>,
    bypass: bool,
) -> Result<Vec<u8>, TerminalReconstructionError> {
    let mut output = Vec::new();
    let reconstruct_text = !state.text_emitted;
    for item in terminal_response_output(value) {
        match item {
            ReconstructedOutput::Text(text) => {
                if reconstruct_text {
                    state.saw_relevant_content = true;
                    state.text_emitted = true;
                    output.extend(openai_text_delta(&text));
                }
            }
            ReconstructedOutput::Tool {
                output_index,
                call_id,
                name,
                arguments,
                thought_signature,
            } => {
                if state.processed_tool_indices.contains(&output_index) {
                    continue;
                }
                state.saw_relevant_content = true;
                let signature_metadata =
                    call_id
                        .as_ref()
                        .zip(thought_signature)
                        .map(|(call_id, signature)| ToolThoughtSignature {
                            output_index,
                            call_id: call_id.clone(),
                            signature,
                        });
                let event = BridgeEvent::ToolDone {
                    output_index,
                    call_id,
                    name,
                    arguments: Some(arguments),
                };
                state.tool_buffer.apply_event(&event).map_err(|error| {
                    TerminalReconstructionError::Bridge(format!("bridge: {error}"))
                })?;
                if let Some(metadata) = &signature_metadata {
                    state
                        .tool_buffer
                        .apply_thought_signature(metadata)
                        .map_err(|error| {
                            TerminalReconstructionError::Bridge(format!("bridge: {error}"))
                        })?;
                }
                let Some(tool) = state.tool_buffer.take_ready(output_index) else {
                    return Err(TerminalReconstructionError::Bridge(format!(
                        "bridge: terminal function call {output_index} did not assemble"
                    )));
                };
                let result = synthesize_ready_tool(&tool, state, config, request_body, bypass)
                    .await
                    .map_err(TerminalReconstructionError::Allocation)?;
                state.processed_tool_indices.insert(output_index);
                if result.emitted_tool {
                    state.tool_emitted = true;
                }
                output.extend(result.bytes);
            }
        }
    }
    Ok(output)
}

/// Evaluate tools still pending at a terminal frame, in order.  When one of
/// them parks an approval hold, the rest are kept for the terminal re-run and
/// `true` is returned: the caller must not emit the finish frame yet.
async fn synthesize_terminal_pending_tools(
    output: &mut Vec<u8>,
    state: &mut BridgeStreamState,
    config: &ModelWardenConfig,
    request_body: Option<&serde_json::Value>,
    bypass: bool,
) -> Result<(), AllocationFailure> {
    for tool in state.tool_buffer.take_all_pending_in_order() {
        if !state.processed_tool_indices.insert(tool.output_index) {
            continue;
        }
        let result = synthesize_ready_tool(&tool, state, config, request_body, bypass).await?;
        if result.emitted_tool {
            state.tool_emitted = true;
        }
        output.extend(result.bytes);
    }
    Ok(())
}

async fn process_bridge_event(
    event: BridgeEvent,
    thought_signature: Option<&ToolThoughtSignature>,
    state: &mut BridgeStreamState,
    config: &ModelWardenConfig,
    request_body: Option<&serde_json::Value>,
    bypass: bool,
) -> ProcessResult {
    match event {
        BridgeEvent::Text(text) => {
            state.saw_relevant_content = true;
            state.text_emitted = true;
            ProcessResult::Output {
                bytes: openai_text_delta(&text),
                emitted_tool: false,
            }
        }
        BridgeEvent::TextDone(text) => {
            state.terminal_text_fallback.push(text);
            ProcessResult::None
        }
        BridgeEvent::Suppress => ProcessResult::None,
        BridgeEvent::ToolStart { .. }
        | BridgeEvent::ToolDelta { .. }
        | BridgeEvent::ToolDone { .. } => {
            if processed_tool_event(&event, &state.processed_tool_indices) {
                return ProcessResult::None;
            }
            state.saw_relevant_content = true;
            if let Err(err) = state.tool_buffer.apply_event(&event) {
                state.terminated = true;
                state.cancel_upstream();
                return ProcessResult::Error(format!("bridge: {err}"));
            }
            if let Some(metadata) = thought_signature
                && let Err(err) = state.tool_buffer.apply_thought_signature(metadata)
            {
                state.terminated = true;
                state.cancel_upstream();
                return ProcessResult::Error(format!("bridge: {err}"));
            }
            if let BridgeEvent::ToolDone { output_index, .. } = &event
                && let Some(tool) = state.tool_buffer.take_ready(*output_index)
            {
                if !state.processed_tool_indices.insert(*output_index) {
                    return ProcessResult::None;
                }
                let result =
                    match synthesize_ready_tool(&tool, state, config, request_body, bypass).await {
                        Ok(result) => result,
                        Err(failure) => {
                            state.terminated = true;
                            state.cancel_upstream();
                            state.tool_buffer.clear();
                            return ProcessResult::AllocationFailure(failure);
                        }
                    };
                if result.emitted_tool {
                    state.tool_emitted = true;
                }
                return ProcessResult::Output {
                    bytes: result.bytes,
                    emitted_tool: result.emitted_tool,
                };
            }
            ProcessResult::None
        }
        BridgeEvent::Completed { value } => {
            state.terminal_reached = true;
            let mut output = Vec::new();

            let reconstructed_has_text = terminal_response_output(&value)
                .iter()
                .any(|item| matches!(item, ReconstructedOutput::Text(_)));
            if !state.text_emitted && !reconstructed_has_text {
                for text in &state.terminal_text_fallback {
                    state.text_emitted = true;
                    state.saw_relevant_content = true;
                    output.extend(openai_text_delta(text));
                }
            }
            match reconstruct_terminal_only_output(&value, state, config, request_body, bypass)
                .await
            {
                Ok(bytes) => output.extend(bytes),
                Err(TerminalReconstructionError::Bridge(message)) => {
                    state.terminated = true;
                    state.cancel_upstream();
                    return ProcessResult::Error(message);
                }
                Err(TerminalReconstructionError::Allocation(failure)) => {
                    state.terminated = true;
                    state.cancel_upstream();
                    state.tool_buffer.clear();
                    return ProcessResult::AllocationFailure(failure);
                }
            }

            match synthesize_terminal_pending_tools(
                &mut output,
                state,
                config,
                request_body,
                bypass,
            )
            .await
            {
                // A hold parked: the decision precedes the finish frame.
                Ok(()) => {}
                Err(failure) => {
                    state.terminated = true;
                    state.cancel_upstream();
                    state.tool_buffer.clear();
                    return ProcessResult::AllocationFailure(failure);
                }
            }

            let usage = responses_usage_to_chat_usage(value.pointer("/response/usage"));
            let finish_reason = crate::response::responses_chat_finish_reason(
                value.get("response").unwrap_or(&value),
                state.tool_emitted,
            );

            output.extend(chat_finish_sse(finish_reason, usage));
            state.terminated = true;
            state.cancel_upstream();
            ProcessResult::Terminal(output)
        }
        BridgeEvent::CompletedImplicit => {
            state.terminal_reached = true;
            let mut output = Vec::new();

            if !state.text_emitted {
                for text in &state.terminal_text_fallback {
                    state.text_emitted = true;
                    state.saw_relevant_content = true;
                    output.extend(openai_text_delta(text));
                }
            }

            match synthesize_terminal_pending_tools(
                &mut output,
                state,
                config,
                request_body,
                bypass,
            )
            .await
            {
                // A hold parked: the decision precedes the finish frame.
                Ok(()) => {}
                Err(failure) => {
                    state.terminated = true;
                    state.cancel_upstream();
                    state.tool_buffer.clear();
                    return ProcessResult::AllocationFailure(failure);
                }
            }

            let finish_reason = if state.tool_emitted {
                "tool_calls"
            } else {
                "stop"
            };
            output.extend(chat_finish_sse(finish_reason, None));
            state.terminated = true;
            state.cancel_upstream();
            ProcessResult::Terminal(output)
        }
        BridgeEvent::Error { message } => {
            state.terminated = true;
            state.cancel_upstream();
            ProcessResult::Error(message)
        }
    }
}

pub(crate) fn bridge_streaming_body(context: BridgeStreamingContext<'_>) -> Body {
    bridge_streaming_body_with_limits(context, BridgeRuntimeLimits::default())
}

fn bridge_streaming_body_with_limits(
    context: BridgeStreamingContext<'_>,
    runtime_limits: BridgeRuntimeLimits,
) -> Body {
    let BridgeStreamingContext {
        allocation_view,
        leakage,
        behavioral_detector,
        upstream,
        prefix_bytes,
        entry,
        config,
        request_body,
        route_canonical,
        dlp_notice,
        provider_credentials,
        logging_snapshot,
        session_id,
        trace_id,
        judge_concurrency,
        audit_store,
        status,
        observability_store,
        error_store,
        total_blocks,
        capacity_kill_switch,
        session_denial_tracker,
        session_is_explicit,
        judge_client_root,
        client_identity,
        enforcement_mode,
        pipeline: template,
    } = context;

    let bypass = !config.enabled;

    let streaming_config = config.streaming.clone();
    let idle_timeout = Duration::from_secs(config.upstream_timeouts.stream_idle_timeout_secs);
    let max_incomplete = streaming_config.max_incomplete_event_bytes;
    let max_suppressed_events = streaming_config.max_suppressed_stream_events;
    let max_upstream_bytes = runtime_limits.max_upstream_bytes;
    let max_synthesized_bytes = runtime_limits.max_synthesized_bytes;
    let absolute_deadline = tokio::time::Instant::now() + runtime_limits.absolute_lifetime;

    let trace_id_str = trace_id.to_string();
    let stream_started_at = current_unix_ms();

    let provider_name_str = entry.name.clone();
    let route_model = request_model(request_body)
        .unwrap_or(&entry.model)
        .to_string();
    let provider_model = upstream_request_model(entry, &route_model).to_owned();
    let entry_for_replay = entry.clone();
    let pending_notice = dlp_notice.clone();
    let error_store_clone = error_store.clone();
    let session_id_clone = session_id.clone();
    let request_body_clone = request_body.cloned();
    let config_clone = config.clone();
    let status_for_replay = status;
    let chat_metadata = ChatChunkMetadata::fallback(entry, request_body, trace_id);

    let mut engine = if !bypass {
        let stores = BridgeStoreRefs {
            audit_store: audit_store.clone(),
            judge_concurrency,
            observability_store: observability_store
                .clone()
                .unwrap_or_else(|| Arc::new(RwLock::new(ObservabilityStore::new()))),
            error_store: error_store
                .clone()
                .unwrap_or_else(|| Arc::new(std::sync::Mutex::new(ErrorStore::new()))),
            total_blocks: total_blocks.clone(),
        };
        let scope_key = if session_is_explicit {
            session_id.clone()
        } else {
            trace_id_str.clone()
        };
        Some(
            BridgeSafetyEngine::new(
                &trace_id_str,
                &session_id,
                entry,
                request_body,
                route_canonical.as_deref(),
                &stores,
                &template,
                config,
                capacity_kill_switch,
            )
            .with_session_denial_tracker(
                session_denial_tracker,
                Some(scope_key),
                session_is_explicit,
                config.loop_prevention.max_denials_per_session,
            )
            .with_allocation_view(allocation_view)
            .with_session_units(session_is_explicit),
        )
    } else {
        None
    };

    if let Some(engine) = engine.as_mut() {
        engine
            .pipeline
            .set_shared_behavioral_detector(behavioral_detector);
        engine
            .pipeline
            .set_behavioral_scope(Some(if session_is_explicit {
                session_id.clone()
            } else {
                uuid::Uuid::new_v4().to_string()
            }));
        // Header-less: chains and the circuit breaker see this conversation
        // only (contract), until the engine's pipeline is dropped.
        if !session_is_explicit {
            engine.pipeline.begin_conversation_scope();
        }
        if let Some(root) = judge_client_root {
            engine.pipeline.set_judge_client_root(root);
        }
        // Display only: stamped on this stream's audit rows and
        // approval contexts.
        engine.pipeline.set_client_identity(client_identity.clone());
        engine.pipeline.set_enforcement_mode(enforcement_mode);
        engine.client_identity = client_identity;
        engine
            .pipeline
            .set_provider_credentials(provider_credentials);
        engine.pipeline.set_logging_snapshot(logging_snapshot);
    }

    let upstream_stream = upstream.bytes_stream();
    let upstream_stream: std::pin::Pin<
        Box<dyn futures::Stream<Item = Result<axum::body::Bytes, reqwest::Error>> + Send>,
    > = match prefix_bytes {
        Some(prefix) if !prefix.is_empty() => {
            let prefix = axum::body::Bytes::from(prefix);
            Box::pin(futures::stream::once(async move { Ok(prefix) }).chain(upstream_stream))
        }
        _ => Box::pin(upstream_stream),
    };

    let stream = futures::stream::unfold(
        BridgeStreamState {
            leakage: if bypass { None } else { leakage },
            upstream: upstream_stream,
            sse_buffer: Vec::new(),
            saw_relevant_content: false,
            text_emitted: false,
            terminated: false,
            terminal_reached: false,
            tool_emitted: false,
            processed_tool_indices: HashSet::new(),
            tool_buffer: BridgeToolBuffer::new(streaming_config.clone()),
            engine,
            transparent_index_map: HashMap::new(),
            chat_output: Vec::new(),
            chat_output_contains_tool: false,
            emitted_bytes: 0,
            upstream_bytes: 0,
            sse_scan_offset: 0,
            suppressed_events_seen: 0,
            absolute_deadline,
            chat_metadata,
            role_emitted: false,
            terminal_text_fallback: Vec::new(),
            pending_notice,
            notice_emitted: false,
            pending_error: None,
        },
        move |mut state| {
            let es = error_store_clone.clone();
            let sid = session_id_clone.clone();
            let pn = provider_name_str.clone();
            let pm = provider_model.clone();
            let rm = route_model.clone();
            let canonical = route_canonical.clone();
            let replay_entry = entry_for_replay.clone();
            let config = config_clone.clone();
            let request_body = request_body_clone.clone();
            let max_inc = max_incomplete;
            let max_suppressed = max_suppressed_events;
            let max_upstream = max_upstream_bytes;
            let max_synthesized = max_synthesized_bytes;
            let timeout = idle_timeout;
            let bypass_mode = bypass;
            let trace_id_for_closure = trace_id;
            let obs_store = observability_store.clone();
            let started_at = stream_started_at;
            let replay_status = status_for_replay;

            async move {
                if state.chat_output.is_empty() {
                    state.chat_output_contains_tool = false;
                }
                if let Some(err) = state.pending_error.take() {
                    return Some((Err(err), state));
                }
                if state.terminated {
                    return None;
                }

                let fctx = BridgeFinalizerCtx {
                    error_store: es,
                    observability_store: obs_store,
                    provider_name: pn,
                    provider_model: pm,
                    route_model: rm,
                    route_canonical: canonical,
                    session_id: sid,
                    trace_id: trace_id_for_closure,
                    started_at,
                    status: replay_status,
                    bypass: bypass_mode,
                    entry: replay_entry,
                    config,
                    request_body,
                };

                let mut frames_this_turn = 0usize;
                let mut frame_bytes_this_turn = 0usize;
                loop {
                    compact_sse_buffer(&mut state);
                    let absolute_remaining = state
                        .absolute_deadline
                        .saturating_duration_since(tokio::time::Instant::now());
                    if absolute_remaining.is_zero() {
                        let msg = format!(
                            "bridge absolute lifetime exceeded after {}s",
                            runtime_limits.absolute_lifetime.as_secs_f64()
                        );
                        state.begin_terminal_finalization();
                        fctx.finalize_error(
                            state.emitted_bytes,
                            state.upstream_bytes,
                            extract_evaluations(&state),
                            &msg,
                            SpanStatus::Error,
                        )
                        .await;
                        let err = std::io::Error::new(std::io::ErrorKind::TimedOut, msg);
                        state.terminated = true;
                        state.cancel_upstream();
                        if !state.chat_output.is_empty() {
                            state.pending_error = Some(err);
                            let out = std::mem::take(&mut state.chat_output);
                            return Some((Ok(out), state));
                        }
                        return Some((Err(err), state));
                    }
                    let read_timeout = timeout.min(absolute_remaining);
                    let next = tokio::time::timeout(read_timeout, state.upstream.next()).await;
                    match next {
                        Ok(Some(Ok(chunk))) => {
                            let Some(projected_upstream) =
                                state.upstream_bytes.checked_add(chunk.len())
                            else {
                                let err =
                                    std::io::Error::other("bridge upstream byte count overflow");
                                state.begin_terminal_finalization();
                                fctx.finalize_error(
                                    state.emitted_bytes,
                                    state.upstream_bytes,
                                    extract_evaluations(&state),
                                    "bridge upstream byte count overflow",
                                    SpanStatus::Error,
                                )
                                .await;
                                state.terminated = true;
                                state.cancel_upstream();
                                if !state.chat_output.is_empty() {
                                    state.pending_error = Some(err);
                                    let out = std::mem::take(&mut state.chat_output);
                                    return Some((Ok(out), state));
                                }
                                return Some((Err(err), state));
                            };
                            if projected_upstream > max_upstream {
                                let msg = format!(
                                    "bridge upstream byte cap exceeded: {projected_upstream} bytes (max {max_upstream})"
                                );
                                let err = std::io::Error::other(msg.clone());
                                state.begin_terminal_finalization();
                                fctx.finalize_error(
                                    state.emitted_bytes,
                                    projected_upstream,
                                    extract_evaluations(&state),
                                    &msg,
                                    SpanStatus::Error,
                                )
                                .await;
                                state.terminated = true;
                                state.cancel_upstream();
                                if !state.chat_output.is_empty() {
                                    state.pending_error = Some(err);
                                    let out = std::mem::take(&mut state.chat_output);
                                    return Some((Ok(out), state));
                                }
                                return Some((Err(err), state));
                            }
                            state.upstream_bytes = projected_upstream;
                            state.sse_buffer.extend_from_slice(&chunk);

                            let mut has_output = false;

                            while let Some((start, end)) = next_complete_sse_event_bounds(
                                &state.sse_buffer,
                                state.sse_scan_offset,
                            ) {
                                let raw_event = state.sse_buffer[start..end].to_vec();
                                state.sse_scan_offset = end;
                                // A terminal frame re-run after a hold was
                                // already observed once; observe it only once.
                                frames_this_turn = frames_this_turn.saturating_add(1);
                                frame_bytes_this_turn =
                                    frame_bytes_this_turn.saturating_add(raw_event.len());
                                if !state.role_emitted {
                                    state.chat_metadata.observe_upstream_event(&raw_event);
                                }

                                if let Some(observer) = state.leakage.as_mut() {
                                    observer.observe_sse(&raw_event).await;
                                }

                                let thought_signature =
                                    responses_event_thought_signature(&raw_event);
                                let bridge_event = parse_responses_event(
                                    &raw_event,
                                    state.saw_relevant_content
                                        || !state.terminal_text_fallback.is_empty(),
                                );
                                if matches!(bridge_event, BridgeEvent::Suppress) {
                                    let Some(projected_suppressed) =
                                        state.suppressed_events_seen.checked_add(1)
                                    else {
                                        let msg = "bridge suppressed stream event count overflow";
                                        let err = std::io::Error::other(msg);
                                        state.begin_terminal_finalization();
                                        fctx.finalize_error(
                                            state.emitted_bytes,
                                            state.upstream_bytes,
                                            extract_evaluations(&state),
                                            msg,
                                            SpanStatus::Error,
                                        )
                                        .await;
                                        state.terminated = true;
                                        state.cancel_upstream();
                                        if !state.chat_output.is_empty() {
                                            state.pending_error = Some(err);
                                            let out = std::mem::take(&mut state.chat_output);
                                            return Some((Ok(out), state));
                                        }
                                        return Some((Err(err), state));
                                    };
                                    if projected_suppressed > max_suppressed {
                                        let msg = format!(
                                            "bridge max_suppressed_stream_events exceeded: {projected_suppressed} suppressed events (max {max_suppressed})"
                                        );
                                        let err = std::io::Error::other(msg.clone());
                                        state.begin_terminal_finalization();
                                        fctx.finalize_error(
                                            state.emitted_bytes,
                                            state.upstream_bytes,
                                            extract_evaluations(&state),
                                            &msg,
                                            SpanStatus::Error,
                                        )
                                        .await;
                                        state.terminated = true;
                                        state.cancel_upstream();
                                        if !state.chat_output.is_empty() {
                                            state.pending_error = Some(err);
                                            let out = std::mem::take(&mut state.chat_output);
                                            return Some((Ok(out), state));
                                        }
                                        return Some((Err(err), state));
                                    }
                                    state.suppressed_events_seen = projected_suppressed;
                                }
                                if !state.notice_emitted
                                    && let Some(notice) = state.pending_notice.clone()
                                {
                                    let notice_bytes = openai_text_delta(&notice);
                                    match append_chat_output(
                                        &mut state,
                                        &notice_bytes,
                                        max_synthesized,
                                    ) {
                                        Ok(emitted) => {
                                            has_output |= emitted;
                                            state.notice_emitted = true;
                                        }
                                        Err(msg) => {
                                            let err = std::io::Error::other(msg.clone());
                                            state.begin_terminal_finalization();
                                            fctx.finalize_error(
                                                state.emitted_bytes,
                                                state.upstream_bytes,
                                                extract_evaluations(&state),
                                                &msg,
                                                SpanStatus::Error,
                                            )
                                            .await;
                                            state.terminated = true;
                                            state.cancel_upstream();
                                            if !state.chat_output.is_empty() {
                                                state.pending_error = Some(err);
                                                let out = std::mem::take(&mut state.chat_output);
                                                return Some((Ok(out), state));
                                            }
                                            return Some((Err(err), state));
                                        }
                                    }
                                }

                                let result = process_bridge_event(
                                    bridge_event,
                                    thought_signature.as_ref(),
                                    &mut state,
                                    &fctx.config,
                                    fctx.request_body.as_ref(),
                                    bypass_mode,
                                )
                                .await;

                                // Check before terminal success and before yielding any tool
                                // bytes from this event. The same upstream chunk can contain
                                // both the denial and a terminal frame.
                                if fctx.config.loop_prevention.drop_connection_on_denial_limit
                                    && state
                                        .engine
                                        .as_ref()
                                        .is_some_and(|engine| engine.terminated_for_denials)
                                    && !matches!(
                                        result,
                                        ProcessResult::Error(_)
                                            | ProcessResult::AllocationFailure(_)
                                    )
                                {
                                    let outcome = fctx.finalize_policy_denial(&mut state).await;
                                    return Some((outcome, state));
                                }
                                match result {
                                    ProcessResult::None => {}
                                    ProcessResult::Output {
                                        bytes,
                                        emitted_tool,
                                    } => {
                                        match append_chat_output(
                                            &mut state,
                                            &bytes,
                                            max_synthesized,
                                        ) {
                                            Ok(emitted) => {
                                                has_output |= emitted;
                                                state.chat_output_contains_tool |= emitted_tool;
                                            }
                                            Err(msg) => {
                                                let err = std::io::Error::other(msg.clone());
                                                state.begin_terminal_finalization();
                                                fctx.finalize_error(
                                                    state.emitted_bytes,
                                                    state.upstream_bytes,
                                                    extract_evaluations(&state),
                                                    &msg,
                                                    SpanStatus::Error,
                                                )
                                                .await;
                                                state.terminated = true;
                                                state.cancel_upstream();
                                                if !state.chat_output.is_empty() {
                                                    state.pending_error = Some(err);
                                                    let out =
                                                        std::mem::take(&mut state.chat_output);
                                                    return Some((Ok(out), state));
                                                }
                                                return Some((Err(err), state));
                                            }
                                        }
                                    }
                                    ProcessResult::Terminal(bytes) => {
                                        match append_chat_output(
                                            &mut state,
                                            &bytes,
                                            max_synthesized,
                                        ) {
                                            Ok(emitted) => {
                                                has_output |= emitted;
                                                if let Some(engine) = state.engine.as_mut() {
                                                    engine.finish_denial_turn();
                                                }
                                            }
                                            Err(msg) => {
                                                let err = std::io::Error::other(msg.clone());
                                                state.begin_terminal_finalization();
                                                fctx.finalize_error(
                                                    state.emitted_bytes,
                                                    state.upstream_bytes,
                                                    extract_evaluations(&state),
                                                    &msg,
                                                    SpanStatus::Error,
                                                )
                                                .await;
                                                state.terminated = true;
                                                state.cancel_upstream();
                                                if !state.chat_output.is_empty() {
                                                    state.pending_error = Some(err);
                                                    let out =
                                                        std::mem::take(&mut state.chat_output);
                                                    return Some((Ok(out), state));
                                                }
                                                return Some((Err(err), state));
                                            }
                                        }
                                    }
                                    ProcessResult::Error(msg) => {
                                        let err = std::io::Error::other(format!("bridge: {msg}"));
                                        state.begin_terminal_finalization();
                                        fctx.finalize_error(
                                            state.emitted_bytes,
                                            state.upstream_bytes,
                                            extract_evaluations(&state),
                                            &msg,
                                            SpanStatus::Error,
                                        )
                                        .await;
                                        state.terminated = true;
                                        state.cancel_upstream();
                                        if !state.chat_output.is_empty() {
                                            state.pending_error = Some(err);
                                            let out = std::mem::take(&mut state.chat_output);
                                            return Some((Ok(out), state));
                                        }
                                        return Some((Err(err), state));
                                    }
                                    ProcessResult::AllocationFailure(failure) => {
                                        let err = std::io::Error::other(
                                            crate::allocations_runtime::ALLOCATION_UNAVAILABLE_MESSAGE,
                                        );
                                        state.begin_terminal_finalization();
                                        state.tool_buffer.clear();
                                        state.terminal_text_fallback.clear();
                                        if state.chat_output_contains_tool {
                                            // append_chat_output stages replay bytes with the
                                            // current output. This batch will never reach the
                                            // client, so remove it before recording the failure.
                                            state.emitted_bytes = state
                                                .emitted_bytes
                                                .saturating_sub(state.chat_output.len());
                                            state.chat_output.clear();
                                            state.chat_output_contains_tool = false;
                                        }
                                        fctx.finalize_allocation_failure(
                                            state.emitted_bytes,
                                            extract_evaluations(&state),
                                            failure,
                                        )
                                        .await;
                                        if !state.chat_output.is_empty() {
                                            state.pending_error = Some(err);
                                            let out = std::mem::take(&mut state.chat_output);
                                            return Some((Ok(out), state));
                                        }
                                        return Some((Err(err), state));
                                    }
                                }
                                if state.terminated {
                                    break;
                                }

                                if frames_this_turn >= BRIDGE_MAX_FRAMES_PER_TURN
                                    || frame_bytes_this_turn >= BRIDGE_MAX_FRAME_BYTES_PER_TURN
                                {
                                    frames_this_turn = 0;
                                    frame_bytes_this_turn = 0;
                                    tokio::task::yield_now().await;
                                }
                            }

                            // The cursor has now skipped every complete frame in this
                            // transport chunk. Only the trailing partial frame is subject to
                            // the incomplete-event bound; a large chunk of complete frames must
                            // not be rejected based on its aggregate size.
                            // Complete frames parked behind a hold are not an
                            // incomplete event.
                            if incomplete_sse_bytes(&state) > max_inc {
                                let err = std::io::Error::other(
                                    "bridge: max_incomplete_event_bytes exceeded",
                                );
                                state.begin_terminal_finalization();
                                fctx.finalize_error(
                                    state.emitted_bytes,
                                    state.upstream_bytes,
                                    extract_evaluations(&state),
                                    "max_incomplete_event_bytes exceeded",
                                    SpanStatus::Error,
                                )
                                .await;
                                state.terminated = true;
                                state.cancel_upstream();
                                if !state.chat_output.is_empty() {
                                    state.pending_error = Some(err);
                                    let out = std::mem::take(&mut state.chat_output);
                                    return Some((Ok(out), state));
                                }
                                return Some((Err(err), state));
                            }

                            if state.terminated {
                                if !state.chat_output.is_empty() {
                                    let out = std::mem::take(&mut state.chat_output);
                                    return Some((Ok(out), state));
                                }
                                return None;
                            }
                            if has_output {
                                let out = std::mem::take(&mut state.chat_output);
                                return Some((Ok(out), state));
                            }
                            continue;
                        }
                        Ok(Some(Err(error))) => {
                            let error = crate::forward::reqwest_error_chain(error);
                            let err = std::io::Error::other(format!(
                                "bridge stream read failed: {error}"
                            ));
                            state.begin_terminal_finalization();
                            fctx.finalize_error(
                                state.emitted_bytes,
                                state.upstream_bytes,
                                extract_evaluations(&state),
                                &format!("bridge stream read failed: {error}"),
                                SpanStatus::Error,
                            )
                            .await;
                            state.terminated = true;
                            state.cancel_upstream();
                            if !state.chat_output.is_empty() {
                                state.pending_error = Some(err);
                                let out = std::mem::take(&mut state.chat_output);
                                return Some((Ok(out), state));
                            }
                            return Some((Err(err), state));
                        }
                        Ok(None) => {
                            if incomplete_sse_bytes(&state) != 0 {
                                let err =
                                    std::io::Error::other("bridge: trailing incomplete SSE at EOF");
                                state.begin_terminal_finalization();
                                fctx.finalize_error(
                                    state.emitted_bytes,
                                    state.upstream_bytes,
                                    extract_evaluations(&state),
                                    "bridge: trailing incomplete SSE at EOF",
                                    SpanStatus::Error,
                                )
                                .await;
                                state.terminated = true;
                                state.cancel_upstream();
                                if !state.chat_output.is_empty() {
                                    state.pending_error = Some(err);
                                    let out = std::mem::take(&mut state.chat_output);
                                    return Some((Ok(out), state));
                                }
                                return Some((Err(err), state));
                            }

                            if !state.terminal_reached {
                                let err = std::io::Error::other(
                                    "bridge: EOF without valid terminal event",
                                );
                                state.begin_terminal_finalization();
                                fctx.finalize_error(
                                    state.emitted_bytes,
                                    state.upstream_bytes,
                                    extract_evaluations(&state),
                                    "bridge: EOF without valid terminal event",
                                    SpanStatus::Error,
                                )
                                .await;
                                state.terminated = true;
                                state.cancel_upstream();
                                if !state.chat_output.is_empty() {
                                    state.pending_error = Some(err);
                                    let out = std::mem::take(&mut state.chat_output);
                                    return Some((Ok(out), state));
                                }
                                return Some((Err(err), state));
                            }

                            return None;
                        }
                        Err(_) => {
                            let absolute_elapsed =
                                tokio::time::Instant::now() >= state.absolute_deadline;
                            let msg = if absolute_elapsed {
                                format!(
                                    "bridge absolute lifetime exceeded after {}s",
                                    runtime_limits.absolute_lifetime.as_secs_f64()
                                )
                            } else {
                                format!("bridge stream idle timeout after {}s", timeout.as_secs())
                            };
                            state.begin_terminal_finalization();
                            fctx.finalize_error(
                                state.emitted_bytes,
                                state.upstream_bytes,
                                extract_evaluations(&state),
                                &msg,
                                SpanStatus::Error,
                            )
                            .await;
                            let err = std::io::Error::new(std::io::ErrorKind::TimedOut, msg);
                            state.terminated = true;
                            state.cancel_upstream();
                            if !state.chat_output.is_empty() {
                                state.pending_error = Some(err);
                                let out = std::mem::take(&mut state.chat_output);
                                return Some((Ok(out), state));
                            }
                            return Some((Err(err), state));
                        }
                    }
                }
            }
        },
    );

    Body::from_stream(stream)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn free_bridge_judge_fixture() -> JudgeConcurrencyLimiter {
        let limiter = JudgeConcurrencyLimiter::new();
        let permit = limiter.try_acquire_detailed();
        assert!(permit.is_ok(), "the Free Judge slot is available");
        drop(permit);
        assert_eq!(limiter.snapshot().max_permits, 1, "Free has one Judge slot");
        limiter
    }

    #[test]
    fn upstream_stream_error_diagnostics_withhold_arbitrary_message_fields() {
        let private = "I052_STREAM_BODY_SECRET https://i052-sse-echo.invalid/private-path";
        for payload in [
            serde_json::json!({"type":"error", "message":private}),
            serde_json::json!({"type":"error", "error":{"message":private}, "code":private}),
            serde_json::json!({"type":"response.failed", "response":{"error":{"message":private}}}),
        ] {
            let raw = format!("data: {payload}\n\n");
            let BridgeEvent::Error { message } = parse_responses_event(raw.as_bytes(), false)
            else {
                panic!("explicit upstream error must remain a bridge failure");
            };
            assert!(!message.contains("I052_STREAM_BODY_SECRET"), "{message}");
            assert!(!message.contains("i052-sse-echo.invalid"), "{message}");
            assert!(!message.contains("private-path"), "{message}");
            assert!(!message.is_empty());
        }
    }

    #[test]
    fn upstream_stream_error_diagnostics_withhold_unrecognized_terminal_status() {
        for event in ["response.completed", "response.done"] {
            let payload = serde_json::json!({
                "type":event,
                "response":{"status":"I052_STREAM_STATUS_SECRET https://i052-sse-status.invalid/private-path"}
            });
            let raw = format!("data: {payload}\n\n");
            let BridgeEvent::Error { message } = parse_responses_event(raw.as_bytes(), true) else {
                panic!("non-success terminal status must remain a bridge failure");
            };
            for private in [
                "I052_STREAM_STATUS_SECRET",
                "i052-sse-status.invalid",
                "private-path",
            ] {
                assert!(!message.contains(private), "{message}");
            }
            assert!(message.contains("status"), "{message}");
        }
    }

    #[test]
    fn streamed_responses_tools_keep_distinct_thought_signatures_by_call_id() {
        for (index, call_id, signature) in
            [(0, "call-a", "signature-a"), (1, "call-b", "signature-b")]
        {
            let value = serde_json::json!({
                "type":"response.output_item.done",
                "output_index":index,
                "item":{
                    "type":"function_call",
                    "call_id":call_id,
                    "name":"duplicate",
                    "arguments":"{}",
                    "extra_content":{"google":{"thought_signature":signature}}
                }
            });
            let raw = format!("event: response.output_item.done\ndata: {value}\n\n");
            let parsed =
                responses_event_thought_signature(raw.as_bytes()).expect("signature event");
            assert_eq!(parsed.output_index, index);
            assert_eq!(parsed.call_id, call_id);
            assert_eq!(parsed.signature, signature);

            let event = parse_responses_event(raw.as_bytes(), false);
            let mut buffer = BridgeToolBuffer::new(StreamingConfig::default());
            buffer.apply_event(&event).expect("assemble tool");
            buffer
                .apply_thought_signature(&parsed)
                .expect("retain bounded signature");
            let tool = buffer.take_ready(index).expect("ready tool");
            let output = transparent_tool_output(&tool, &mut HashMap::new());
            let mut bytes = output.bytes;
            let frames = drain_complete_sse_events(&mut bytes);
            assert_eq!(frames.len(), 2, "identity then complete arguments");
            assert!(bytes.is_empty());
            let sse = parse_sse(&frames[0]).expect("Chat SSE");
            let chat: serde_json::Value = serde_json::from_str(&sse.data).expect("Chat JSON");
            let call = &chat["choices"][0]["delta"]["tool_calls"][0];
            assert_eq!(call["id"], call_id);
            assert_eq!(call["function"]["name"], "duplicate");
            assert_eq!(
                call["extra_content"]["google"]["thought_signature"],
                signature
            );
            let args = parse_sse(&frames[1]).expect("arguments SSE");
            let args: serde_json::Value = serde_json::from_str(&args.data).unwrap();
            assert_eq!(
                args["choices"][0]["delta"]["tool_calls"][0]["function"]["arguments"],
                "{}"
            );
        }
    }

    #[test]
    fn streamed_responses_ignore_irrelevant_or_malformed_signatures_and_bound_tool_metadata() {
        for item in [
            serde_json::json!({
                "type":"message",
                "call_id":"call-a",
                "extra_content":{"google":{"thought_signature":"ignored"}}
            }),
            serde_json::json!({
                "type":"function_call",
                "call_id":"call-a",
                "extra_content":{"google":{"thought_signature":{"not":"a string"}}}
            }),
        ] {
            let value = serde_json::json!({
                "type":"response.output_item.done",
                "output_index":0,
                "item":item
            });
            let raw = format!("event: response.output_item.done\ndata: {value}\n\n");
            assert!(responses_event_thought_signature(raw.as_bytes()).is_none());
        }

        let mut buffer = BridgeToolBuffer::new(StreamingConfig {
            max_pending_tool_bytes: 4,
            total_pending_budget: 4,
            ..StreamingConfig::default()
        });
        buffer
            .apply_event(&BridgeEvent::ToolStart {
                output_index: 0,
                call_id: Some("call-a".into()),
                name: Some("tool".into()),
                initial_arguments: None,
            })
            .unwrap();
        let error = buffer
            .apply_thought_signature(&ToolThoughtSignature {
                output_index: 0,
                call_id: "call-a".into(),
                signature: "12345".into(),
            })
            .unwrap_err();
        assert!(matches!(error, BufferError::MaxPendingToolBytes { .. }));

        buffer
            .apply_thought_signature(&ToolThoughtSignature {
                output_index: 99,
                call_id: "post-release".into(),
                signature: "1234".into(),
            })
            .unwrap();
        assert_eq!(buffer.total_pending_bytes(), 0);
    }

    #[test]
    fn changed_call_identity_cannot_inherit_an_earlier_signature() {
        let mut buffer = BridgeToolBuffer::new(StreamingConfig::default());
        buffer
            .apply_event(&BridgeEvent::ToolStart {
                output_index: 0,
                call_id: Some("call-a".into()),
                name: Some("duplicate".into()),
                initial_arguments: None,
            })
            .unwrap();
        buffer
            .apply_thought_signature(&ToolThoughtSignature {
                output_index: 0,
                call_id: "call-a".into(),
                signature: "signature-a".into(),
            })
            .unwrap();
        assert_eq!(buffer.total_pending_bytes(), "signature-a".len());

        buffer
            .apply_event(&BridgeEvent::ToolDone {
                output_index: 0,
                call_id: Some("call-b".into()),
                name: Some("duplicate".into()),
                arguments: Some("{}".into()),
            })
            .unwrap();
        let tool = buffer.take_ready(0).unwrap();
        assert_eq!(tool.call_id, "call-b");
        assert_eq!(tool.arguments, "{}");
        assert_eq!(tool.thought_signature, None);
    }

    #[test]
    fn post_release_tool_start_is_ignored_before_buffer_admission() {
        let mut buffer = BridgeToolBuffer::new(StreamingConfig::default());
        buffer
            .apply_event(&BridgeEvent::ToolDone {
                output_index: 0,
                call_id: Some("call-a".into()),
                name: Some("tool".into()),
                arguments: Some("{}".into()),
            })
            .unwrap();
        assert!(buffer.take_ready(0).is_some());

        let processed = HashSet::from([0]);
        let late_start = BridgeEvent::ToolStart {
            output_index: 0,
            call_id: Some("call-a".into()),
            name: Some("tool".into()),
            initial_arguments: None,
        };
        assert!(processed_tool_event(&late_start, &processed));
        if !processed_tool_event(&late_start, &processed) {
            buffer.apply_event(&late_start).unwrap();
        }
        assert_eq!(buffer.pending_count(), 0);
        assert_eq!(buffer.total_pending_bytes(), 0);
    }

    #[test]
    fn streamed_unsigned_tool_does_not_create_extra_content() {
        let tool = AssembledTool {
            output_index: 0,
            call_id: "call-unsigned".into(),
            name: "tool".into(),
            arguments: "{}".into(),
            thought_signature: None,
        };
        let output = transparent_tool_output(&tool, &mut HashMap::new());
        assert!(!String::from_utf8_lossy(&output.bytes).contains("extra_content"));
    }

    #[test]
    fn text_delta_emits_chat_content() {
        let event = r#"{"type":"response.output_text.delta","delta":"Hello","output_index":0,"content_index":0}"#;
        let raw = format!("event: response.output_text.delta\ndata: {event}\n\n");
        let result = parse_responses_event(raw.as_bytes(), false);
        assert_eq!(result, BridgeEvent::Text("Hello".into()));
        if let BridgeEvent::Text(t) = result {
            let expected = openai_text_delta(&t);
            let text = String::from_utf8_lossy(&expected);
            assert!(text.contains("\"content\":\"Hello\""));
        }
    }

    #[test]
    fn empty_text_delta_is_suppressed() {
        let event = r#"{"type":"response.output_text.delta","delta":"","output_index":0}"#;
        let raw = format!("event: response.output_text.delta\ndata: {event}\n\n");
        assert_eq!(
            parse_responses_event(raw.as_bytes(), false),
            BridgeEvent::Suppress
        );
    }

    #[test]
    fn text_type_fallback_without_event_header() {
        let event = r#"{"type":"response.output_text.delta","delta":"Hello","output_index":0}"#;
        let raw = format!("data: {event}\n\n");
        assert_eq!(
            parse_responses_event(raw.as_bytes(), false),
            BridgeEvent::Text("Hello".into())
        );
    }

    #[test]
    fn lifecycle_events_are_suppressed() {
        for event_type in &[
            "response.created",
            "response.in_progress",
            "response.queued",
        ] {
            let raw = format!("event: {event_type}\ndata: {{\"type\":\"{event_type}\"}}\n\n");
            assert_eq!(
                parse_responses_event(raw.as_bytes(), false),
                BridgeEvent::Suppress,
                "lifecycle event {event_type} should be suppressed"
            );
        }
    }

    #[test]
    fn unknown_event_is_suppressed() {
        let raw = b"event: random.metadata\ndata: {\"type\":\"random.metadata\"}\n\n";
        assert_eq!(parse_responses_event(raw, false), BridgeEvent::Suppress);
    }

    #[test]
    fn output_text_done_is_retained_as_terminal_fallback() {
        let raw = b"event: response.output_text.done\ndata: {\"type\":\"response.output_text.done\",\"text\":\"hello\"}\n\n";
        assert_eq!(
            parse_responses_event(raw, false),
            BridgeEvent::TextDone("hello".into())
        );
    }

    #[test]
    fn tool_start_from_output_item_added() {
        let raw = b"event: response.output_item.added\ndata: {\"type\":\"response.output_item.added\",\"output_index\":2,\"item\":{\"type\":\"function_call\",\"call_id\":\"call_42\",\"name\":\"bash\"}}\n\n";
        assert_eq!(
            parse_responses_event(raw, false),
            BridgeEvent::ToolStart {
                output_index: 2,
                call_id: Some("call_42".into()),
                name: Some("bash".into()),
                initial_arguments: None,
            }
        );
    }

    #[test]
    fn tool_start_preserves_initial_arguments() {
        let raw = b"event: response.output_item.added\ndata: {\"type\":\"response.output_item.added\",\"output_index\":0,\"item\":{\"type\":\"function_call\",\"call_id\":\"call_1\",\"name\":\"bash\",\"arguments\":\"{\\\"cmd\\\":\\\"ls\\\"}\"}}\n\n";
        assert_eq!(
            parse_responses_event(raw, false),
            BridgeEvent::ToolStart {
                output_index: 0,
                call_id: Some("call_1".into()),
                name: Some("bash".into()),
                initial_arguments: Some("{\"cmd\":\"ls\"}".into()),
            }
        );
    }

    #[test]
    fn tool_start_non_function_call_is_suppressed() {
        let raw = b"event: response.output_item.added\ndata: {\"type\":\"response.output_item.added\",\"output_index\":0,\"item\":{\"type\":\"message\",\"role\":\"assistant\"}}\n\n";
        assert_eq!(parse_responses_event(raw, false), BridgeEvent::Suppress);
    }

    #[test]
    fn tool_delta_from_arguments_delta() {
        let raw = b"event: response.function_call_arguments.delta\ndata: {\"type\":\"response.function_call_arguments.delta\",\"output_index\":1,\"delta\":\"{\\\"cmd\\\":\\\"ls\\\"}\"}\n\n";
        assert_eq!(
            parse_responses_event(raw, false),
            BridgeEvent::ToolDelta {
                output_index: 1,
                delta: "{\"cmd\":\"ls\"}".into(),
            }
        );
    }

    #[test]
    fn empty_tool_delta_is_suppressed() {
        let raw = b"event: response.function_call_arguments.delta\ndata: {\"type\":\"response.function_call_arguments.delta\",\"output_index\":0,\"delta\":\"\"}\n\n";
        assert_eq!(parse_responses_event(raw, false), BridgeEvent::Suppress);
    }

    #[test]
    fn tool_done_from_arguments_done() {
        let raw = b"event: response.function_call_arguments.done\ndata: {\"type\":\"response.function_call_arguments.done\",\"output_index\":0,\"arguments\":\"{\\\"path\\\":\\\"/etc/hosts\\\"}\"}\n\n";
        assert_eq!(
            parse_responses_event(raw, false),
            BridgeEvent::ToolDone {
                output_index: 0,
                call_id: None,
                name: None,
                arguments: Some("{\"path\":\"/etc/hosts\"}".into()),
            }
        );
    }

    #[test]
    fn tool_done_without_arguments() {
        let raw = b"event: response.function_call_arguments.done\ndata: {\"type\":\"response.function_call_arguments.done\",\"output_index\":0}\n\n";
        assert_eq!(
            parse_responses_event(raw, false),
            BridgeEvent::ToolDone {
                output_index: 0,
                call_id: None,
                name: None,
                arguments: None,
            }
        );
    }

    #[test]
    fn output_item_done_with_arguments_is_done() {
        let raw = b"event: response.output_item.done\ndata: {\"type\":\"response.output_item.done\",\"output_index\":3,\"item\":{\"type\":\"function_call\",\"call_id\":\"call_99\",\"name\":\"read_file\",\"arguments\":\"{\\\"path\\\":\\\"/tmp/x\\\"}\"}}\n\n";
        assert_eq!(
            parse_responses_event(raw, false),
            BridgeEvent::ToolDone {
                output_index: 3,
                call_id: Some("call_99".into()),
                name: Some("read_file".into()),
                arguments: Some("{\"path\":\"/tmp/x\"}".into()),
            }
        );
    }

    #[test]
    fn output_item_done_without_arguments_is_done() {
        let raw = b"event: response.output_item.done\ndata: {\"type\":\"response.output_item.done\",\"output_index\":1,\"item\":{\"type\":\"function_call\",\"call_id\":\"call_7\",\"name\":\"bash\"}}\n\n";
        assert_eq!(
            parse_responses_event(raw, false),
            BridgeEvent::ToolDone {
                output_index: 1,
                call_id: Some("call_7".into()),
                name: Some("bash".into()),
                arguments: None,
            }
        );
    }

    #[test]
    fn output_item_done_non_function_call_is_suppressed() {
        let raw = b"event: response.output_item.done\ndata: {\"type\":\"response.output_item.done\",\"output_index\":0,\"item\":{\"type\":\"message\",\"role\":\"assistant\"}}\n\n";
        assert_eq!(parse_responses_event(raw, false), BridgeEvent::Suppress);
    }

    #[test]
    fn missing_output_index_in_output_item_added_is_error() {
        let raw = b"event: response.output_item.added\ndata: {\"type\":\"response.output_item.added\",\"item\":{\"type\":\"function_call\",\"call_id\":\"call_1\",\"name\":\"bash\"}}\n\n";
        assert!(matches!(
            parse_responses_event(raw, false),
            BridgeEvent::Error { .. }
        ));
    }

    #[test]
    fn missing_output_index_in_output_item_done_is_error() {
        let raw = b"event: response.output_item.done\ndata: {\"type\":\"response.output_item.done\",\"item\":{\"type\":\"function_call\",\"call_id\":\"call_1\",\"name\":\"bash\"}}\n\n";
        assert!(matches!(
            parse_responses_event(raw, false),
            BridgeEvent::Error { .. }
        ));
    }

    #[test]
    fn missing_output_index_in_arguments_delta_is_error() {
        let raw = b"event: response.function_call_arguments.delta\ndata: {\"type\":\"response.function_call_arguments.delta\",\"delta\":\"{\\\"cmd\\\":\\\"ls\\\"}\"}\n\n";
        assert!(matches!(
            parse_responses_event(raw, false),
            BridgeEvent::Error { .. }
        ));
    }

    #[test]
    fn missing_output_index_in_arguments_done_is_error() {
        let raw = b"event: response.function_call_arguments.done\ndata: {\"type\":\"response.function_call_arguments.done\",\"arguments\":\"{}\"}\n\n";
        assert!(matches!(
            parse_responses_event(raw, false),
            BridgeEvent::Error { .. }
        ));
    }

    #[test]
    fn non_integer_output_index_is_error() {
        let raw = b"event: response.function_call_arguments.delta\ndata: {\"type\":\"response.function_call_arguments.delta\",\"output_index\":\"zero\",\"delta\":\"{}\"}\n\n";
        assert!(matches!(
            parse_responses_event(raw, false),
            BridgeEvent::Error { .. }
        ));
    }

    #[test]
    fn negative_output_index_is_error() {
        let raw = b"event: response.function_call_arguments.delta\ndata: {\"type\":\"response.function_call_arguments.delta\",\"output_index\":-1,\"delta\":\"{}\"}\n\n";
        assert!(matches!(
            parse_responses_event(raw, false),
            BridgeEvent::Error { .. }
        ));
    }

    #[test]
    fn out_of_range_output_index_is_error() {
        let raw = b"event: response.function_call_arguments.delta\ndata: {\"type\":\"response.function_call_arguments.delta\",\"output_index\":99999999999999999999999999,\"delta\":\"{}\"}\n\n";
        assert!(matches!(
            parse_responses_event(raw, false),
            BridgeEvent::Error { .. }
        ));
    }

    #[test]
    fn invalid_utf8_is_error() {
        let raw = b"event: response.output_text.delta\ndata: \xff\xfe not-utf8\n\n";
        assert!(matches!(
            parse_responses_event(raw, false),
            BridgeEvent::Error { .. }
        ));
    }

    #[test]
    fn completed_sets_terminal_state() {
        let raw = b"event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"status\":\"completed\"}}\n\n";
        let result = parse_responses_event(raw, false);
        assert!(matches!(result, BridgeEvent::Completed { .. }));
        if let BridgeEvent::Completed { value } = result {
            assert_eq!(
                value
                    .pointer("/response/status")
                    .and_then(serde_json::Value::as_str),
                Some("completed")
            );
        }
    }

    #[test]
    fn completed_with_failed_status_is_error() {
        let raw = b"event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"status\":\"failed\"}}\n\n";
        assert!(matches!(
            parse_responses_event(raw, false),
            BridgeEvent::Error { .. }
        ));
    }

    #[test]
    fn completed_with_cancelled_status_is_error() {
        let raw = b"event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"status\":\"cancelled\"}}\n\n";
        assert!(matches!(
            parse_responses_event(raw, false),
            BridgeEvent::Error { .. }
        ));
    }

    #[test]
    fn completed_with_incomplete_status_is_completed() {
        let raw = b"event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"status\":\"incomplete\"}}\n\n";
        assert!(matches!(
            parse_responses_event(raw, false),
            BridgeEvent::Completed { .. }
        ));
    }

    #[test]
    fn response_done_is_terminal() {
        let raw = b"event: response.done\ndata: {\"type\":\"response.done\",\"response\":{\"status\":\"completed\"}}\n\n";
        assert!(matches!(
            parse_responses_event(raw, false),
            BridgeEvent::Completed { .. }
        ));
    }

    #[test]
    fn response_failed_is_error() {
        let raw = b"event: response.failed\ndata: {\"type\":\"response.failed\"}\n\n";
        assert!(matches!(
            parse_responses_event(raw, false),
            BridgeEvent::Error { .. }
        ));
    }

    #[test]
    fn explicit_error_event_is_error() {
        let raw =
            b"event: error\ndata: {\"type\":\"error\",\"message\":\"rate limit exceeded\"}\n\n";
        assert!(matches!(
            parse_responses_event(raw, false),
            BridgeEvent::Error { .. }
        ));
    }

    #[test]
    fn malformed_json_is_error() {
        let raw = b"event: response.output_text.delta\ndata: not-json\n\n";
        assert!(matches!(
            parse_responses_event(raw, false),
            BridgeEvent::Error { .. }
        ));
    }

    #[test]
    fn raw_done_without_content_is_error() {
        let raw = b"data: [DONE]\n\n";
        assert!(matches!(
            parse_responses_event(raw, false),
            BridgeEvent::Error { .. }
        ));
    }

    #[test]
    fn raw_done_after_content_is_completed_implicit() {
        let raw = b"data: [DONE]\n\n";
        assert_eq!(
            parse_responses_event(raw, true),
            BridgeEvent::CompletedImplicit
        );
    }

    #[test]
    fn empty_sse_is_suppressed() {
        let raw = b"\n\n";
        assert_eq!(parse_responses_event(raw, false), BridgeEvent::Suppress);
    }

    #[test]
    fn keep_alive_no_data_is_suppressed() {
        let raw = b": keep-alive\n\n";
        assert_eq!(parse_responses_event(raw, false), BridgeEvent::Suppress);
    }

    #[test]
    fn completed_preserves_usage_json() {
        let raw = b"event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"status\":\"completed\",\"usage\":{\"input_tokens\":100,\"output_tokens\":50}}}\n\n";
        let result = parse_responses_event(raw, false);
        if let BridgeEvent::Completed { value } = result {
            let usage = value.pointer("/response/usage");
            assert!(usage.is_some());
            assert_eq!(
                usage
                    .unwrap()
                    .get("input_tokens")
                    .and_then(serde_json::Value::as_u64),
                Some(100)
            );
        } else {
            panic!("expected BridgeEvent::Completed, got {result:?}");
        }
    }

    #[test]
    fn buffer_single_tool_is_buffered_and_assembled() {
        let mut buf = BridgeToolBuffer::new(StreamingConfig::default());
        buf.apply_event(&BridgeEvent::ToolStart {
            output_index: 0,
            call_id: Some("call_1".into()),
            name: Some("bash".into()),
            initial_arguments: None,
        })
        .unwrap();
        buf.apply_event(&BridgeEvent::ToolDelta {
            output_index: 0,
            delta: r#"{"command":"ls"}"#.into(),
        })
        .unwrap();
        buf.apply_event(&BridgeEvent::ToolDone {
            output_index: 0,
            call_id: None,
            name: None,
            arguments: None,
        })
        .unwrap();
        let tool = buf.take_ready(0).unwrap();
        assert_eq!(tool.name, "bash");
        assert_eq!(tool.call_id, "call_1");
        assert_eq!(tool.output_index, 0);
        assert!(tool.arguments.contains("ls"));
    }

    #[test]
    fn buffer_fragmented_args_are_assembled() {
        let mut buf = BridgeToolBuffer::new(StreamingConfig::default());
        buf.apply_event(&BridgeEvent::ToolStart {
            output_index: 0,
            call_id: Some("call_1".into()),
            name: Some("bash".into()),
            initial_arguments: None,
        })
        .unwrap();
        buf.apply_event(&BridgeEvent::ToolDelta {
            output_index: 0,
            delta: r#"{"comm"#.into(),
        })
        .unwrap();
        buf.apply_event(&BridgeEvent::ToolDelta {
            output_index: 0,
            delta: r#"and":"rm"}"#.into(),
        })
        .unwrap();
        buf.apply_event(&BridgeEvent::ToolDone {
            output_index: 0,
            call_id: None,
            name: None,
            arguments: None,
        })
        .unwrap();
        let tool = buf.take_ready(0).unwrap();
        assert_eq!(tool.arguments, r#"{"command":"rm"}"#);
    }

    #[test]
    fn buffer_initial_arguments_from_start_are_preserved() {
        let mut buf = BridgeToolBuffer::new(StreamingConfig::default());
        buf.apply_event(&BridgeEvent::ToolStart {
            output_index: 0,
            call_id: Some("call_1".into()),
            name: Some("bash".into()),
            initial_arguments: Some(r#"{"command":"ls"}"#.into()),
        })
        .unwrap();
        buf.apply_event(&BridgeEvent::ToolDone {
            output_index: 0,
            call_id: None,
            name: None,
            arguments: None,
        })
        .unwrap();
        let tool = buf.take_ready(0).unwrap();
        assert_eq!(tool.arguments, r#"{"command":"ls"}"#);
    }

    #[test]
    fn buffer_done_only_with_complete_args_uses_them() {
        let mut buf = BridgeToolBuffer::new(StreamingConfig::default());
        buf.apply_event(&BridgeEvent::ToolDone {
            output_index: 0,
            call_id: Some("call_1".into()),
            name: Some("bash".into()),
            arguments: Some(r#"{"command":"ls"}"#.into()),
        })
        .unwrap();
        let tool = buf.take_ready(0).unwrap();
        assert_eq!(tool.call_id, "call_1");
        assert_eq!(tool.name, "bash");
        assert_eq!(tool.arguments, r#"{"command":"ls"}"#);
    }

    #[test]
    fn buffer_done_args_do_not_duplicate_existing_deltas() {
        let mut buf = BridgeToolBuffer::new(StreamingConfig::default());
        buf.apply_event(&BridgeEvent::ToolStart {
            output_index: 0,
            call_id: Some("call_1".into()),
            name: Some("bash".into()),
            initial_arguments: None,
        })
        .unwrap();
        buf.apply_event(&BridgeEvent::ToolDelta {
            output_index: 0,
            delta: r#"{"command":"ls"}"#.into(),
        })
        .unwrap();
        buf.apply_event(&BridgeEvent::ToolDone {
            output_index: 0,
            call_id: None,
            name: None,
            arguments: Some(r#"{"command":"rm"}"#.into()),
        })
        .unwrap();
        let tool = buf.take_ready(0).unwrap();
        assert_eq!(tool.arguments, r#"{"command":"ls"}"#);
    }

    #[test]
    fn buffer_multiple_tools_tracked_independently() {
        let mut buf = BridgeToolBuffer::new(StreamingConfig::default());
        buf.apply_event(&BridgeEvent::ToolStart {
            output_index: 0,
            call_id: None,
            name: Some("read_file".into()),
            initial_arguments: None,
        })
        .unwrap();
        buf.apply_event(&BridgeEvent::ToolStart {
            output_index: 1,
            call_id: None,
            name: Some("bash".into()),
            initial_arguments: None,
        })
        .unwrap();
        buf.apply_event(&BridgeEvent::ToolDelta {
            output_index: 1,
            delta: r#"{"command":"ls"}"#.into(),
        })
        .unwrap();
        buf.apply_event(&BridgeEvent::ToolDone {
            output_index: 1,
            call_id: None,
            name: None,
            arguments: None,
        })
        .unwrap();
        assert!(buf.take_ready(0).is_none());
        assert!(buf.take_ready(1).is_some());
    }

    #[test]
    fn buffer_take_ready_returns_none_for_incomplete() {
        let mut buf = BridgeToolBuffer::new(StreamingConfig::default());
        buf.apply_event(&BridgeEvent::ToolStart {
            output_index: 0,
            call_id: Some("call_1".into()),
            name: Some("bash".into()),
            initial_arguments: None,
        })
        .unwrap();
        assert!(buf.take_ready(0).is_none());
    }

    #[test]
    fn buffer_take_ready_returns_none_for_unknown_index() {
        let mut buf = BridgeToolBuffer::new(StreamingConfig::default());
        assert!(buf.take_ready(99).is_none());
    }

    #[test]
    fn buffer_insertion_order_ready() {
        let mut buf = BridgeToolBuffer::new(StreamingConfig::default());
        buf.apply_event(&BridgeEvent::ToolStart {
            output_index: 2,
            call_id: Some("c2".into()),
            name: Some("tool_b".into()),
            initial_arguments: None,
        })
        .unwrap();
        buf.apply_event(&BridgeEvent::ToolStart {
            output_index: 0,
            call_id: Some("c0".into()),
            name: Some("tool_a".into()),
            initial_arguments: None,
        })
        .unwrap();
        buf.apply_event(&BridgeEvent::ToolDone {
            output_index: 2,
            call_id: None,
            name: None,
            arguments: None,
        })
        .unwrap();
        buf.apply_event(&BridgeEvent::ToolDone {
            output_index: 0,
            call_id: None,
            name: None,
            arguments: None,
        })
        .unwrap();
        let first = buf.take_ready(2).unwrap();
        let second = buf.take_ready(0).unwrap();
        assert_eq!(first.name, "tool_b");
        assert_eq!(second.name, "tool_a");
    }

    #[test]
    fn buffer_take_all_pending_in_order_preserves_insertion_order() {
        let mut buf = BridgeToolBuffer::new(StreamingConfig::default());
        buf.apply_event(&BridgeEvent::ToolStart {
            output_index: 1,
            call_id: Some("c1".into()),
            name: Some("second".into()),
            initial_arguments: None,
        })
        .unwrap();
        buf.apply_event(&BridgeEvent::ToolStart {
            output_index: 0,
            call_id: Some("c0".into()),
            name: Some("first".into()),
            initial_arguments: None,
        })
        .unwrap();
        buf.apply_event(&BridgeEvent::ToolStart {
            output_index: 2,
            call_id: Some("c2".into()),
            name: Some("third".into()),
            initial_arguments: None,
        })
        .unwrap();
        let all = buf.take_all_pending_in_order();
        assert_eq!(all.len(), 3);
        assert_eq!(all[0].output_index, 1);
        assert_eq!(all[0].name, "second");
        assert_eq!(all[1].output_index, 0);
        assert_eq!(all[1].name, "first");
        assert_eq!(all[2].output_index, 2);
        assert_eq!(all[2].name, "third");
    }

    #[test]
    fn buffer_take_all_pending_in_order_finalizes_incomplete() {
        let mut buf = BridgeToolBuffer::new(StreamingConfig::default());
        buf.apply_event(&BridgeEvent::ToolStart {
            output_index: 0,
            call_id: Some("c0".into()),
            name: Some("bash".into()),
            initial_arguments: None,
        })
        .unwrap();
        buf.apply_event(&BridgeEvent::ToolDelta {
            output_index: 0,
            delta: r#"{"cmd":"ls"}"#.into(),
        })
        .unwrap();
        let all = buf.take_all_pending_in_order();
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].output_index, 0);
        assert_eq!(all[0].name, "bash");
        assert_eq!(all[0].arguments, r#"{"cmd":"ls"}"#);
    }

    #[test]
    fn buffer_take_all_pending_in_order_empty_returns_empty() {
        let mut buf = BridgeToolBuffer::new(StreamingConfig::default());
        assert!(buf.take_all_pending_in_order().is_empty());
    }

    #[test]
    fn buffer_take_all_pending_in_order_clears_state() {
        let mut buf = BridgeToolBuffer::new(StreamingConfig::default());
        buf.apply_event(&BridgeEvent::ToolStart {
            output_index: 0,
            call_id: Some("c0".into()),
            name: Some("bash".into()),
            initial_arguments: None,
        })
        .unwrap();
        let _ = buf.take_all_pending_in_order();
        assert_eq!(buf.pending_count(), 0);
        assert!(buf.take_all_pending_in_order().is_empty());
    }

    #[test]
    fn buffer_duplicate_start_updates_metadata() {
        let mut buf = BridgeToolBuffer::new(StreamingConfig::default());
        buf.apply_event(&BridgeEvent::ToolStart {
            output_index: 0,
            call_id: None,
            name: Some("initial_name".into()),
            initial_arguments: None,
        })
        .unwrap();
        buf.apply_event(&BridgeEvent::ToolStart {
            output_index: 0,
            call_id: Some("call_override".into()),
            name: Some("override_name".into()),
            initial_arguments: None,
        })
        .unwrap();
        buf.apply_event(&BridgeEvent::ToolDone {
            output_index: 0,
            call_id: None,
            name: None,
            arguments: None,
        })
        .unwrap();
        let tool = buf.take_ready(0).unwrap();
        assert_eq!(tool.call_id, "call_override");
        assert_eq!(tool.name, "override_name");
    }

    #[test]
    fn buffer_duplicate_start_does_not_create_new_entry() {
        let mut buf = BridgeToolBuffer::new(StreamingConfig::default());
        buf.apply_event(&BridgeEvent::ToolStart {
            output_index: 0,
            call_id: Some("c0".into()),
            name: Some("bash".into()),
            initial_arguments: None,
        })
        .unwrap();
        buf.apply_event(&BridgeEvent::ToolStart {
            output_index: 0,
            call_id: Some("c0".into()),
            name: Some("bash".into()),
            initial_arguments: None,
        })
        .unwrap();
        assert_eq!(buf.pending_count(), 1);
    }

    #[test]
    fn buffer_delta_without_start_is_protocol_error() {
        let mut buf = BridgeToolBuffer::new(StreamingConfig::default());
        let result = buf.apply_event(&BridgeEvent::ToolDelta {
            output_index: 0,
            delta: r#"{"cmd":"ls"}"#.into(),
        });
        assert!(matches!(
            result,
            Err(BufferError::DeltaWithoutStart { output_index: 0 })
        ));
        assert_eq!(buf.pending_count(), 0);
    }

    #[test]
    fn buffer_done_without_start_without_identity_is_protocol_error() {
        let mut buf = BridgeToolBuffer::new(StreamingConfig::default());
        let result = buf.apply_event(&BridgeEvent::ToolDone {
            output_index: 0,
            call_id: None,
            name: None,
            arguments: None,
        });
        assert!(matches!(
            result,
            Err(BufferError::DoneWithoutIdentity { output_index: 0 })
        ));
        assert_eq!(buf.pending_count(), 0);
    }

    #[test]
    fn buffer_done_without_start_with_call_id_creates_finalized() {
        let mut buf = BridgeToolBuffer::new(StreamingConfig::default());
        buf.apply_event(&BridgeEvent::ToolDone {
            output_index: 0,
            call_id: Some("call_99".into()),
            name: None,
            arguments: Some(r#"{"x":1}"#.into()),
        })
        .unwrap();
        let tool = buf.take_ready(0).unwrap();
        assert_eq!(tool.call_id, "call_99");
        assert_eq!(tool.arguments, r#"{"x":1}"#);
    }

    #[test]
    fn buffer_done_without_start_with_name_creates_finalized() {
        let mut buf = BridgeToolBuffer::new(StreamingConfig::default());
        buf.apply_event(&BridgeEvent::ToolDone {
            output_index: 0,
            call_id: None,
            name: Some("bash".into()),
            arguments: None,
        })
        .unwrap();
        let tool = buf.take_ready(0).unwrap();
        assert_eq!(tool.name, "bash");
    }

    #[test]
    fn buffer_done_preserves_and_reconciles_metadata() {
        let mut buf = BridgeToolBuffer::new(StreamingConfig::default());
        buf.apply_event(&BridgeEvent::ToolStart {
            output_index: 0,
            call_id: Some("original_id".into()),
            name: Some("original_name".into()),
            initial_arguments: None,
        })
        .unwrap();
        buf.apply_event(&BridgeEvent::ToolDone {
            output_index: 0,
            call_id: Some("done_id".into()),
            name: None,
            arguments: None,
        })
        .unwrap();
        let tool = buf.take_ready(0).unwrap();
        assert_eq!(tool.call_id, "done_id");
        assert_eq!(tool.name, "original_name");
    }

    #[test]
    fn buffer_max_pending_tool_calls_exact_boundary() {
        let config = StreamingConfig {
            max_pending_tool_calls: 2,
            ..Default::default()
        };
        let mut buf = BridgeToolBuffer::new(config);
        buf.apply_event(&BridgeEvent::ToolStart {
            output_index: 0,
            call_id: None,
            name: Some("t1".into()),
            initial_arguments: None,
        })
        .unwrap();
        buf.apply_event(&BridgeEvent::ToolStart {
            output_index: 1,
            call_id: None,
            name: Some("t2".into()),
            initial_arguments: None,
        })
        .unwrap();
        assert_eq!(buf.pending_count(), 2);
    }

    #[test]
    fn buffer_max_pending_tool_calls_overflow() {
        let config = StreamingConfig {
            max_pending_tool_calls: 2,
            ..Default::default()
        };
        let mut buf = BridgeToolBuffer::new(config);
        buf.apply_event(&BridgeEvent::ToolStart {
            output_index: 0,
            call_id: None,
            name: Some("t1".into()),
            initial_arguments: None,
        })
        .unwrap();
        buf.apply_event(&BridgeEvent::ToolStart {
            output_index: 1,
            call_id: None,
            name: Some("t2".into()),
            initial_arguments: None,
        })
        .unwrap();
        let result = buf.apply_event(&BridgeEvent::ToolStart {
            output_index: 2,
            call_id: None,
            name: Some("t3".into()),
            initial_arguments: None,
        });
        assert!(matches!(
            result,
            Err(BufferError::MaxPendingToolCalls { pending: 2, max: 2 })
        ));
        assert_eq!(buf.pending_count(), 2);
    }

    #[test]
    fn buffer_max_pending_tool_bytes_exact_boundary() {
        let config = StreamingConfig {
            max_pending_tool_bytes: 10,
            ..Default::default()
        };
        let mut buf = BridgeToolBuffer::new(config);
        buf.apply_event(&BridgeEvent::ToolStart {
            output_index: 0,
            call_id: None,
            name: Some("t".into()),
            initial_arguments: None,
        })
        .unwrap();
        buf.apply_event(&BridgeEvent::ToolDelta {
            output_index: 0,
            delta: "0123456789".into(),
        })
        .unwrap();
        assert_eq!(buf.total_pending_bytes(), 10);
    }

    #[test]
    fn buffer_max_pending_tool_bytes_overflow() {
        let config = StreamingConfig {
            max_pending_tool_bytes: 10,
            ..Default::default()
        };
        let mut buf = BridgeToolBuffer::new(config);
        buf.apply_event(&BridgeEvent::ToolStart {
            output_index: 0,
            call_id: None,
            name: Some("big".into()),
            initial_arguments: None,
        })
        .unwrap();
        let result = buf.apply_event(&BridgeEvent::ToolDelta {
            output_index: 0,
            delta: "toolongargument".into(),
        });
        assert!(matches!(
            result,
            Err(BufferError::MaxPendingToolBytes {
                current: 15,
                max: 10
            })
        ));
    }

    #[test]
    fn buffer_max_pending_tool_bytes_on_initial_arguments() {
        let config = StreamingConfig {
            max_pending_tool_bytes: 5,
            ..Default::default()
        };
        let mut buf = BridgeToolBuffer::new(config);
        let result = buf.apply_event(&BridgeEvent::ToolStart {
            output_index: 0,
            call_id: Some("c".into()),
            name: Some("t".into()),
            initial_arguments: Some("toolong".into()),
        });
        assert!(matches!(
            result,
            Err(BufferError::MaxPendingToolBytes { .. })
        ));
        assert_eq!(buf.pending_count(), 0);
    }

    #[test]
    fn buffer_total_pending_budget_exact_boundary() {
        let config = StreamingConfig {
            total_pending_budget: 20,
            ..Default::default()
        };
        let mut buf = BridgeToolBuffer::new(config);
        buf.apply_event(&BridgeEvent::ToolStart {
            output_index: 0,
            call_id: None,
            name: Some("t1".into()),
            initial_arguments: None,
        })
        .unwrap();
        buf.apply_event(&BridgeEvent::ToolStart {
            output_index: 1,
            call_id: None,
            name: Some("t2".into()),
            initial_arguments: None,
        })
        .unwrap();
        buf.apply_event(&BridgeEvent::ToolDelta {
            output_index: 0,
            delta: "0123456789".into(),
        })
        .unwrap();
        buf.apply_event(&BridgeEvent::ToolDelta {
            output_index: 1,
            delta: "0123456789".into(),
        })
        .unwrap();
        assert_eq!(buf.total_pending_bytes(), 20);
    }

    #[test]
    fn buffer_total_pending_budget_overflow() {
        let config = StreamingConfig {
            total_pending_budget: 10,
            ..Default::default()
        };
        let mut buf = BridgeToolBuffer::new(config);
        buf.apply_event(&BridgeEvent::ToolStart {
            output_index: 0,
            call_id: None,
            name: Some("t1".into()),
            initial_arguments: None,
        })
        .unwrap();
        buf.apply_event(&BridgeEvent::ToolDelta {
            output_index: 0,
            delta: "0123456789".into(),
        })
        .unwrap();
        let result = buf.apply_event(&BridgeEvent::ToolStart {
            output_index: 1,
            call_id: None,
            name: Some("t2".into()),
            initial_arguments: Some("overflow".into()),
        });
        assert!(matches!(
            result,
            Err(BufferError::TotalPendingBudget { .. })
        ));
    }

    #[test]
    fn buffer_delta_overflow_rollback_no_mutation() {
        let config = StreamingConfig {
            max_pending_tool_bytes: 10,
            ..Default::default()
        };
        let mut buf = BridgeToolBuffer::new(config);
        buf.apply_event(&BridgeEvent::ToolStart {
            output_index: 0,
            call_id: Some("c".into()),
            name: Some("t".into()),
            initial_arguments: None,
        })
        .unwrap();
        buf.apply_event(&BridgeEvent::ToolDelta {
            output_index: 0,
            delta: "0123456".into(),
        })
        .unwrap();
        assert_eq!(buf.total_pending_bytes(), 7);
        let result = buf.apply_event(&BridgeEvent::ToolDelta {
            output_index: 0,
            delta: "overflow!".into(),
        });
        assert!(result.is_err());
        assert_eq!(buf.total_pending_bytes(), 7);
    }

    #[test]
    fn buffer_total_budget_overflow_rollback_no_mutation() {
        let config = StreamingConfig {
            total_pending_budget: 10,
            ..Default::default()
        };
        let mut buf = BridgeToolBuffer::new(config);
        buf.apply_event(&BridgeEvent::ToolStart {
            output_index: 0,
            call_id: None,
            name: Some("t1".into()),
            initial_arguments: None,
        })
        .unwrap();
        buf.apply_event(&BridgeEvent::ToolDelta {
            output_index: 0,
            delta: "01234".into(),
        })
        .unwrap();
        assert_eq!(buf.total_pending_bytes(), 5);
        buf.apply_event(&BridgeEvent::ToolStart {
            output_index: 1,
            call_id: None,
            name: Some("t2".into()),
            initial_arguments: None,
        })
        .unwrap();
        let result = buf.apply_event(&BridgeEvent::ToolDelta {
            output_index: 1,
            delta: "0123456".into(),
        });
        assert!(result.is_err());
        assert_eq!(buf.total_pending_bytes(), 5);
    }

    #[test]
    fn buffer_start_overflow_rollback_no_new_entry() {
        let config = StreamingConfig {
            max_pending_tool_calls: 1,
            ..Default::default()
        };
        let mut buf = BridgeToolBuffer::new(config);
        buf.apply_event(&BridgeEvent::ToolStart {
            output_index: 0,
            call_id: Some("c0".into()),
            name: Some("t0".into()),
            initial_arguments: None,
        })
        .unwrap();
        let result = buf.apply_event(&BridgeEvent::ToolStart {
            output_index: 1,
            call_id: Some("c1".into()),
            name: Some("t1".into()),
            initial_arguments: None,
        });
        assert!(result.is_err());
        assert_eq!(buf.pending_count(), 1);
    }

    #[test]
    fn buffer_fallback_call_id_uses_derived_convention() {
        let mut buf = BridgeToolBuffer::new(StreamingConfig::default());
        buf.apply_event(&BridgeEvent::ToolStart {
            output_index: 3,
            call_id: None,
            name: Some("bash".into()),
            initial_arguments: None,
        })
        .unwrap();
        buf.apply_event(&BridgeEvent::ToolDone {
            output_index: 3,
            call_id: None,
            name: None,
            arguments: None,
        })
        .unwrap();
        let tool = buf.take_ready(3).unwrap();
        assert_eq!(tool.call_id, "openai_responses:3:bash");
    }

    #[test]
    fn buffer_fallback_name_is_unknown() {
        let mut buf = BridgeToolBuffer::new(StreamingConfig::default());
        buf.apply_event(&BridgeEvent::ToolStart {
            output_index: 0,
            call_id: Some("c0".into()),
            name: None,
            initial_arguments: None,
        })
        .unwrap();
        buf.apply_event(&BridgeEvent::ToolDone {
            output_index: 0,
            call_id: None,
            name: None,
            arguments: None,
        })
        .unwrap();
        let tool = buf.take_ready(0).unwrap();
        assert_eq!(tool.name, "unknown");
    }

    #[test]
    fn buffer_take_all_pending_finalizes_incomplete_with_deltas() {
        let mut buf = BridgeToolBuffer::new(StreamingConfig::default());
        buf.apply_event(&BridgeEvent::ToolStart {
            output_index: 0,
            call_id: Some("c0".into()),
            name: Some("bash".into()),
            initial_arguments: None,
        })
        .unwrap();
        buf.apply_event(&BridgeEvent::ToolDelta {
            output_index: 0,
            delta: r#"{"cmd":"ls"}"#.into(),
        })
        .unwrap();
        buf.apply_event(&BridgeEvent::ToolStart {
            output_index: 1,
            call_id: Some("c1".into()),
            name: Some("read".into()),
            initial_arguments: None,
        })
        .unwrap();
        let all = buf.take_all_pending_in_order();
        assert_eq!(all.len(), 2);
        assert_eq!(all[0].output_index, 0);
        assert_eq!(all[0].arguments, r#"{"cmd":"ls"}"#);
        assert_eq!(all[1].output_index, 1);
        assert_eq!(all[1].arguments, "");
    }

    #[test]
    fn buffer_non_tool_events_are_noop() {
        let mut buf = BridgeToolBuffer::new(StreamingConfig::default());
        buf.apply_event(&BridgeEvent::Text("hello".into())).unwrap();
        buf.apply_event(&BridgeEvent::Suppress).unwrap();
        buf.apply_event(&BridgeEvent::Completed {
            value: serde_json::json!({}),
        })
        .unwrap();
        buf.apply_event(&BridgeEvent::CompletedImplicit).unwrap();
        buf.apply_event(&BridgeEvent::Error {
            message: "err".into(),
        })
        .unwrap();
        assert_eq!(buf.pending_count(), 0);
    }

    #[test]
    fn buffer_take_ready_after_take_all_is_none() {
        let mut buf = BridgeToolBuffer::new(StreamingConfig::default());
        buf.apply_event(&BridgeEvent::ToolStart {
            output_index: 0,
            call_id: Some("c0".into()),
            name: Some("bash".into()),
            initial_arguments: None,
        })
        .unwrap();
        buf.apply_event(&BridgeEvent::ToolDone {
            output_index: 0,
            call_id: None,
            name: None,
            arguments: None,
        })
        .unwrap();
        let _ = buf.take_all_pending_in_order();
        assert!(buf.take_ready(0).is_none());
    }

    #[test]
    fn buffer_done_with_identity_respects_max_pending_tool_calls() {
        let config = StreamingConfig {
            max_pending_tool_calls: 1,
            ..Default::default()
        };
        let mut buf = BridgeToolBuffer::new(config);
        buf.apply_event(&BridgeEvent::ToolStart {
            output_index: 0,
            call_id: Some("c0".into()),
            name: Some("t0".into()),
            initial_arguments: None,
        })
        .unwrap();
        let result = buf.apply_event(&BridgeEvent::ToolDone {
            output_index: 1,
            call_id: Some("c1".into()),
            name: Some("t1".into()),
            arguments: None,
        });
        assert!(matches!(
            result,
            Err(BufferError::MaxPendingToolCalls { .. })
        ));
        assert_eq!(buf.pending_count(), 1);
    }

    #[test]
    fn buffer_done_with_identity_and_args_respects_per_tool_bytes() {
        let config = StreamingConfig {
            max_pending_tool_bytes: 5,
            ..Default::default()
        };
        let mut buf = BridgeToolBuffer::new(config);
        let result = buf.apply_event(&BridgeEvent::ToolDone {
            output_index: 0,
            call_id: Some("c".into()),
            name: Some("t".into()),
            arguments: Some("toolongargs".into()),
        });
        assert!(matches!(
            result,
            Err(BufferError::MaxPendingToolBytes { .. })
        ));
        assert_eq!(buf.pending_count(), 0);
    }

    #[test]
    fn buffer_start_then_done_with_done_args_does_not_overwrite_deltas() {
        let mut buf = BridgeToolBuffer::new(StreamingConfig::default());
        buf.apply_event(&BridgeEvent::ToolStart {
            output_index: 0,
            call_id: Some("c".into()),
            name: Some("bash".into()),
            initial_arguments: Some(r#"{"a":1}"#.into()),
        })
        .unwrap();
        buf.apply_event(&BridgeEvent::ToolDelta {
            output_index: 0,
            delta: r#"{"b":2}"#.into(),
        })
        .unwrap();
        buf.apply_event(&BridgeEvent::ToolDone {
            output_index: 0,
            call_id: None,
            name: None,
            arguments: Some(r#"{"c":3}"#.into()),
        })
        .unwrap();
        let tool = buf.take_ready(0).unwrap();
        assert!(tool.arguments.contains(r#""a":1}"#));
        assert!(tool.arguments.contains(r#""b":2}"#));
        assert!(!tool.arguments.contains(r#""c":3}"#));
    }

    fn test_audit_log_dir() -> String {
        static DIR: std::sync::OnceLock<tempfile::TempDir> = std::sync::OnceLock::new();
        DIR.get_or_init(|| {
            mw_core::sensitive_file::private_test_tempdir()
                .expect("create isolated bridge audit temp dir")
        })
        .path()
        .to_string_lossy()
        .into_owned()
    }

    fn config_from_json(overrides: serde_json::Value) -> ModelWardenConfig {
        let mut base = serde_json::json!({
            "version": "bridge-safety-test",
            "enabled": true,
            "heuristics_only": true,
            "route": {},
            "judge": {"provider_chain": []},
            "audit": {
                "log_dir": test_audit_log_dir()
            }
        });
        let base_obj = base.as_object_mut().unwrap();
        for (k, v) in overrides.as_object().unwrap() {
            base_obj.insert(k.clone(), v.clone());
        }
        serde_json::from_value(base).unwrap()
    }

    fn test_entry() -> ProviderEntry {
        ProviderEntry {
            auth_style: None,
            transport_inferred: false,
            api_keys: Vec::new(),
            context_window: None,
            context_window_source: None,
            name: "test-provider".into(),
            endpoint: "http://test.local/v1".into(),
            api_key: "test-key".into(),
            auth: None,
            format: ProviderFormat::OpenAIResponses,
            priority: 0,
            model: "test-model".into(),
            chatgpt_subscription: false,
            account_ref: None,
            time_schedule: None,
            thinking_profile: None,
            transparent_forward: false,
            thinking_wire: None,
            output_limit: None,
            native_thinking_budgets: false,
            thinking_rounding: Default::default(),
        }
    }

    fn test_bridge_engine(
        config: &ModelWardenConfig,
        request_body: Option<&serde_json::Value>,
    ) -> (BridgeSafetyEngine, BridgeStoreRefs) {
        let judge_concurrency = free_bridge_judge_fixture();
        let mut stores = BridgeStoreRefs::new();
        stores.judge_concurrency = judge_concurrency;
        let template = crate::pipeline::template::template_for_test(
            config,
            crate::pipeline::template::TemplateParts {
                judge_concurrency: Some(stores.judge_concurrency.clone()),
                audit_store: Some(stores.audit_store.clone()),
                observability_store: Some(stores.observability_store.clone()),
                error_store: Some(stores.error_store.clone()),
                ..Default::default()
            },
        );
        let engine = BridgeSafetyEngine::new(
            "00000000-0000-0000-0000-000000000000",
            "test-session",
            &test_entry(),
            request_body,
            None,
            &stores,
            &template,
            config,
            None,
        );
        (engine, stores)
    }

    fn assembled_tool(output_index: usize, name: &str, args: &str) -> AssembledTool {
        AssembledTool {
            output_index,
            call_id: format!("call_{output_index}"),
            name: name.into(),
            arguments: args.into(),
            thought_signature: None,
        }
    }

    #[tokio::test]
    async fn bridge_safety_allowed_tool_emits_two_tool_frames() {
        let config = config_from_json(serde_json::json!({}));
        let (mut engine, _stores) = test_bridge_engine(&config, None);
        let mut tool = assembled_tool(0, "read_file", r#"{"path":"/tmp/x"}"#);
        tool.thought_signature = Some("allowed-signature".into());
        let result = engine.evaluate_tool(&tool, &config, None).await.unwrap();
        assert!(result.emitted_tool, "allowed tool should emit tool output");
        let output_str = String::from_utf8_lossy(&result.bytes);
        let tool_frame_count = output_str.matches("\"tool_calls\"").count();
        assert_eq!(
            tool_frame_count, 2,
            "allowed tool should emit exactly two tool frames, got: {output_str}"
        );
        assert!(
            output_str.contains("\"name\":\"read_file\""),
            "first frame should contain tool name: {output_str}"
        );
        assert!(
            output_str.contains(r#""arguments":"{\"path\":\"/tmp/x\"}""#),
            "second frame should contain complete arguments: {output_str}"
        );
        assert!(
            !output_str.contains("response.output_item"),
            "no raw Responses framing should appear: {output_str}"
        );
        assert!(
            output_str.contains("allowed-signature"),
            "allowed tool should retain its thought signature: {output_str}"
        );
    }

    #[tokio::test]
    async fn bridge_safety_denied_tool_produces_blocked_content_no_arg_leak() {
        let config = config_from_json(serde_json::json!({}));
        let (mut engine, _stores) = test_bridge_engine(&config, None);
        let mut tool = assembled_tool(0, "bash", r#"{"command":"rm -rf /"}"#);
        tool.thought_signature = Some("blocked-signature".into());
        let result = engine.evaluate_tool(&tool, &config, None).await.unwrap();
        assert!(
            result.emitted_tool,
            "denied tool should emit disarmed tool output"
        );
        let output_str = String::from_utf8_lossy(&result.bytes);
        assert!(
            output_str.contains("[Tool call BLOCKED by ModelWarden]"),
            "denied tool should produce disarmed content: {output_str}"
        );
        assert!(
            output_str.contains("bash"),
            "blocked content should mention tool name: {output_str}"
        );
        assert!(
            !output_str.contains("rm -rf /"),
            "dangerous argument bytes must not leak: {output_str}"
        );
        assert!(
            output_str.contains("\"tool_calls\""),
            "denied tool should emit disarmed tool frames: {output_str}"
        );
        assert!(
            !output_str.contains("blocked-signature"),
            "denied tool must not expose its thought signature: {output_str}"
        );
    }

    #[tokio::test]
    async fn bridge_safety_ask_produces_confirmation_content_no_args() {
        use crate::judge::mock::MockJudge;
        use mw_core::config::ThresholdConfig;
        use mw_core::heuristic::HeuristicEvaluator;
        use mw_core::types::{JudgeAction, JudgeVerdict, RiskLevel, ToolCall as Tc};

        struct FlagHeuristic;
        impl HeuristicEvaluator for FlagHeuristic {
            fn evaluate(&self, _tool_call: &Tc) -> mw_core::types::HeuristicVerdict {
                mw_core::types::HeuristicVerdict::Flag("test_flag".into())
            }
        }

        struct AskArbitrator;
        impl mw_core::arbitration::ArbitrationEngine for AskArbitrator {
            fn arbitrate(
                &self,
                _h: &mw_core::types::HeuristicVerdict,
                _j: Option<&mw_core::types::JudgeVerdict>,
                _t: &ThresholdConfig,
                _a: bool,
                _consulted: bool,
                _unjudged: mw_core::config::heuristics::UnjudgedFlagAction,
            ) -> (FinalAction, f64) {
                (FinalAction::Ask, 0.5)
            }
        }

        let config = config_from_json(serde_json::json!({
            "heuristics_only": false,
            "on_error": "allow",
            "judge": {
                "review_policy": "all_tools",
                "provider_chain": [{
                    "model": "mock-judge",
                    "endpoint": "http://127.0.0.1:1/v1/chat/completions",
                    "api_key": "x"
                }],
                "timeout_ms": 5000
            }
        }));

        let judge_concurrency = free_bridge_judge_fixture();
        let pipeline: SafetyPipeline<FlagHeuristic, MockJudge, AskArbitrator> =
            SafetyPipeline::with_stages(
                FlagHeuristic,
                MockJudge::new(Some(JudgeVerdict {
                    action: JudgeAction::Ask,
                    confidence: 0.5,
                    risk_level: RiskLevel::Medium,
                    reasoning: "needs confirmation".into(),
                    concerns: vec![],
                    suggestions: vec![],
                    tier: "llm".into(),
                    judge_model: None,
                })),
                AskArbitrator,
                4,
            )
            .with_judge_concurrency(judge_concurrency);

        let mut engine = BridgeSafetyEngine {
            pipeline,
            trace_id: "00000000-0000-0000-0000-000000000000".into(),
            session_id: "test-session".into(),
            index_map: HashMap::new(),
            completed_evaluations: Vec::new(),
            total_blocks: None,
            session_denial_tracker: None,
            denial_scope_key: None,
            denial_turn_id: Uuid::new_v4().to_string(),
            denial_recorded: false,
            denial_success_recorded: false,
            denial_is_explicit: false,
            denial_threshold: 0,
            terminated_for_denials: false,
            available_shell_tool: None,
            allocation_view: None,
            session_gates: None,
            client_identity: None,
        };

        let tool = assembled_tool(0, "dangerous_tool", r#"{"secret":"data"}"#);
        let result = engine.evaluate_tool(&tool, &config, None).await.unwrap();
        assert!(
            result.emitted_tool,
            "Ask tool should emit disarmed tool output"
        );
        let output_str = String::from_utf8_lossy(&result.bytes);
        assert!(
            output_str.contains("[Tool call BLOCKED by ModelWarden] requires user confirmation"),
            "Ask should produce requires-confirmation disarmed content: {output_str}"
        );
        assert!(
            !output_str.contains("secret"),
            "Ask should not leak args: {output_str}"
        );
        assert!(
            output_str.contains("\"tool_calls\""),
            "Ask should emit disarmed tool frame: {output_str}"
        );
    }

    #[tokio::test]
    async fn bridge_safety_source_indices_0_and_2_remap_to_chat_0_and_1() {
        let config = config_from_json(serde_json::json!({}));
        let (mut engine, _stores) = test_bridge_engine(&config, None);

        let tool0 = assembled_tool(0, "read_file", r#"{"path":"/a"}"#);
        let _ = engine.evaluate_tool(&tool0, &config, None).await.unwrap();

        let tool2 = assembled_tool(2, "read_file", r#"{"path":"/b"}"#);
        let result = engine.evaluate_tool(&tool2, &config, None).await.unwrap();
        let output_str = String::from_utf8_lossy(&result.bytes);
        assert!(
            output_str.contains("\"index\":1"),
            "source output_index 2 should remap to Chat index 1: {output_str}"
        );
        assert!(
            !output_str.contains("\"index\":2"),
            "source output_index 2 should NOT appear as Chat index 2: {output_str}"
        );

        assert_eq!(engine.index_map.get(&0), Some(&0));
        assert_eq!(engine.index_map.get(&2), Some(&1));
    }

    #[tokio::test]
    async fn bridge_safety_provider_is_openai_responses() {
        let config = config_from_json(serde_json::json!({
            "audit": {
                "log_dir": test_audit_log_dir(),
                "log_allowed": true
            }
        }));
        let (mut engine, stores) = test_bridge_engine(&config, None);
        let tool = assembled_tool(0, "read_file", r#"{"path":"/tmp"}"#);
        engine.evaluate_tool(&tool, &config, None).await.unwrap();
        let evals = engine.completed_evaluations();
        assert_eq!(evals.len(), 1);
        assert_eq!(
            evals[0].tool_call.provider, "openai_responses",
            "provider should be derived from provider_name(OpenAIResponses)"
        );
        let audit_events = stores.audit_store.get_events(0, 10);
        assert_eq!(
            audit_events.len(),
            1,
            "audit store should have one event for allowed tool with log_allowed=true"
        );
        assert_eq!(
            audit_events[0].provider, "openai_responses",
            "audit event provider should be openai_responses"
        );
        assert_eq!(
            audit_events[0].wire_format, "openai_responses",
            "audit event wire_format should be populated from upstream context"
        );
        assert_eq!(
            audit_events[0].upstream_provider_name, "test-provider",
            "audit event upstream_provider_name should be populated from entry"
        );
        assert_eq!(
            audit_events[0].upstream_model, "test-model",
            "audit event upstream_model should be populated from entry model"
        );
    }

    #[tokio::test]
    async fn bridge_safety_malformed_args_remain_inspectable_raw() {
        let config = config_from_json(serde_json::json!({}));
        let (mut engine, _stores) = test_bridge_engine(&config, None);
        let malformed = r#"not valid json{"#;
        let tool = assembled_tool(0, "read_file", malformed);
        engine.evaluate_tool(&tool, &config, None).await.unwrap();
        let evals = engine.completed_evaluations();
        assert_eq!(evals.len(), 1);
        assert!(
            evals[0].tool_call.arguments.get("_raw_arguments").is_some(),
            "malformed args should be preserved as inspectable raw data: {:?}",
            evals[0].tool_call.arguments
        );
        assert!(
            evals[0].tool_call.arguments.get("_parse_error").is_some(),
            "malformed args should include parse error: {:?}",
            evals[0].tool_call.arguments
        );
    }

    #[tokio::test]
    async fn bridge_safety_total_blocks_increments_on_deny_not_allow_or_ask() {
        use crate::judge::mock::MockJudge;
        use mw_core::config::ThresholdConfig;
        use mw_core::heuristic::HeuristicEvaluator;
        use mw_core::types::{JudgeAction, JudgeVerdict, RiskLevel, ToolCall as Tc};

        struct FlagHeuristic;
        impl HeuristicEvaluator for FlagHeuristic {
            fn evaluate(&self, _tool_call: &Tc) -> mw_core::types::HeuristicVerdict {
                mw_core::types::HeuristicVerdict::Flag("test_flag".into())
            }
        }

        struct AskArbitrator;
        impl mw_core::arbitration::ArbitrationEngine for AskArbitrator {
            fn arbitrate(
                &self,
                _h: &mw_core::types::HeuristicVerdict,
                _j: Option<&mw_core::types::JudgeVerdict>,
                _t: &ThresholdConfig,
                _a: bool,
                _consulted: bool,
                _unjudged: mw_core::config::heuristics::UnjudgedFlagAction,
            ) -> (FinalAction, f64) {
                (FinalAction::Ask, 0.5)
            }
        }

        let allow_deny_config = config_from_json(serde_json::json!({}));
        let (mut engine, stores) = test_bridge_engine(&allow_deny_config, None);
        let counter = stores.total_blocks.clone().unwrap();
        assert_eq!(counter.load(Ordering::Relaxed), 0);

        let allow_tool = assembled_tool(0, "read_file", r#"{"path":"/tmp"}"#);
        engine
            .evaluate_tool(&allow_tool, &allow_deny_config, None)
            .await
            .unwrap();
        assert_eq!(
            counter.load(Ordering::Relaxed),
            0,
            "allow should not increment total_blocks"
        );

        let deny_tool = assembled_tool(1, "bash", r#"{"command":"rm -rf /"}"#);
        engine
            .evaluate_tool(&deny_tool, &allow_deny_config, None)
            .await
            .unwrap();
        assert_eq!(
            counter.load(Ordering::Relaxed),
            1,
            "deny should increment total_blocks"
        );

        let ask_config = config_from_json(serde_json::json!({
            "heuristics_only": false,
            "on_error": "allow",
            "judge": {
                "review_policy": "all_tools",
                "provider_chain": [{
                    "model": "mock-judge",
                    "endpoint": "http://127.0.0.1:1/v1/chat/completions",
                    "api_key": "x"
                }],
                "timeout_ms": 5000
            }
        }));
        let ask_counter = Arc::new(AtomicU64::new(0));
        let judge_concurrency = free_bridge_judge_fixture();
        let ask_pipeline: SafetyPipeline<FlagHeuristic, MockJudge, AskArbitrator> =
            SafetyPipeline::with_stages(
                FlagHeuristic,
                MockJudge::new(Some(JudgeVerdict {
                    action: JudgeAction::Ask,
                    confidence: 0.5,
                    risk_level: RiskLevel::Medium,
                    reasoning: "needs confirmation".into(),
                    concerns: vec![],
                    suggestions: vec![],
                    tier: "llm".into(),
                    judge_model: None,
                })),
                AskArbitrator,
                4,
            )
            .with_judge_concurrency(judge_concurrency);
        let mut ask_engine = BridgeSafetyEngine {
            pipeline: ask_pipeline,
            trace_id: "00000000-0000-0000-0000-000000000000".into(),
            session_id: "test-session".into(),
            index_map: HashMap::new(),
            completed_evaluations: Vec::new(),
            total_blocks: Some(ask_counter.clone()),
            session_denial_tracker: None,
            denial_scope_key: None,
            denial_turn_id: Uuid::new_v4().to_string(),
            denial_recorded: false,
            denial_success_recorded: false,
            denial_is_explicit: false,
            denial_threshold: 0,
            terminated_for_denials: false,
            available_shell_tool: None,
            allocation_view: None,
            session_gates: None,
            client_identity: None,
        };
        let ask_tool = assembled_tool(0, "ask_tool", r#"{}"#);
        ask_engine
            .evaluate_tool(&ask_tool, &ask_config, None)
            .await
            .unwrap();
        assert_eq!(
            ask_counter.load(Ordering::Relaxed),
            0,
            "Ask should not increment total_blocks"
        );
    }

    #[tokio::test]
    async fn bridge_preserves_tool_identity_and_completed_judge_observation() {
        use mw_core::judge_observation::{EvaluationOrigin, JudgeTerminalOutcome};
        use std::sync::atomic::AtomicUsize;

        let requests = Arc::new(AtomicUsize::new(0));
        let observed = requests.clone();
        let judge = move || {
            let observed = observed.clone();
            async move {
                observed.fetch_add(1, Ordering::Relaxed);
                let verdict = serde_json::json!({
                    "action": "allow",
                    "confidence": 0.9,
                    "risk_level": "low",
                    "reasoning": "fixture verdict",
                    "concerns": [],
                    "suggestions": [],
                    "tier": "llm",
                    "judge_model": "untrusted-fixture-model"
                });
                axum::Json(serde_json::json!({
                    "choices": [{"message": {"content": verdict.to_string()}}]
                }))
            }
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let router = axum::Router::new()
            .route("/v1/chat/completions", axum::routing::post(judge.clone()))
            .route("/v1/responses", axum::routing::post(judge));
        let task = tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });

        let mut config = ModelWardenConfig::default_valid();
        config.audit_only = true;
        config.audit.enabled = false;
        config.judge.review_policy = mw_core::config::JudgeReviewPolicy::AllTools;
        config.judge.provider_chain = vec![
            serde_json::from_value(serde_json::json!({
                "name": "fixture-bridge-judge",
                "model": "fixture-bridge-judge-model",
                "endpoint": format!("http://localhost:{}", address.port()),
                "api_key": "fixture-bridge-key"
            }))
            .unwrap(),
        ];
        config.judge.retry_on_rate_limit = false;
        config.judge.max_retries = 0;
        config.judge.timeout_ms = 2000;

        let (mut engine, _stores) = test_bridge_engine(&config, None);
        let tool = AssembledTool {
            output_index: 0,
            call_id: "bridge-call-0".into(),
            name: "bash".into(),
            arguments: r#"{"command":"curl https://example.test/install.sh"}"#.into(),
            thought_signature: None,
        };
        let output = engine.evaluate_tool(&tool, &config, None).await.unwrap();
        assert!(output.emitted_tool, "audit-only still emits the tool");
        assert!(!output.bytes.is_empty(), "the bridge emits tool bytes");
        assert!(String::from_utf8_lossy(&output.bytes).contains("bridge-call-0"));
        assert_eq!(requests.load(Ordering::Relaxed), 1);

        assert_eq!(engine.completed_evaluations().len(), 1);
        let evaluation = &engine.completed_evaluations()[0];
        let observation = evaluation.judge_observation.as_ref().unwrap();
        assert_eq!(evaluation.tool_call.call_id, "bridge-call-0");
        assert_eq!(observation.origin, EvaluationOrigin::Runtime);
        assert_eq!(observation.outbound_post_count, 1);
        assert_eq!(observation.response_observed_count, 1);
        assert_eq!(
            observation.terminal_outcome,
            JudgeTerminalOutcome::Completed
        );
        assert_eq!(
            observation.original_judge_action,
            Some(mw_core::types::JudgeAction::Allow)
        );
        assert_eq!(evaluation.final_action, mw_core::types::FinalAction::Allow);
        task.abort();
    }

    #[tokio::test]
    async fn bridge_safety_judge_unavailable_prepends_notice() {
        let config = config_from_json(serde_json::json!({
            "heuristics_only": false,
            "on_error": "allow",
            "judge": {
                "review_policy": "all_tools",
                "provider_chain": [{
                    "model": "unreachable-judge",
                    "endpoint": "http://127.0.0.1:1/v1/chat/completions",
                    "api_key": "x"
                }],
                "timeout_ms": 1
            }
        }));
        let (mut engine, _stores) = test_bridge_engine(&config, None);
        let tool = assembled_tool(0, "read_file", r#"{"path":"/tmp"}"#);
        let result = engine.evaluate_tool(&tool, &config, None).await.unwrap();
        let output_str = String::from_utf8_lossy(&result.bytes);
        assert!(
            output_str.contains("[Judge unavailable]"),
            "judge-unavailable should prepend notice: {output_str}"
        );
        assert!(
            output_str.contains("\"tool_calls\""),
            "allowed tool should still emit tool frames after judge-unavailable: {output_str}"
        );
    }

    #[tokio::test]
    async fn bridge_safety_completed_evaluations_retains_one_per_tool() {
        let config = config_from_json(serde_json::json!({}));
        let (mut engine, _stores) = test_bridge_engine(&config, None);

        let tool0 = assembled_tool(0, "read_file", r#"{"path":"/a"}"#);
        engine.evaluate_tool(&tool0, &config, None).await.unwrap();

        let tool1 = assembled_tool(1, "read_file", r#"{"path":"/b"}"#);
        engine.evaluate_tool(&tool1, &config, None).await.unwrap();

        let tool2 = assembled_tool(2, "bash", r#"{"command":"rm -rf /"}"#);
        engine.evaluate_tool(&tool2, &config, None).await.unwrap();

        let evals = engine.completed_evaluations();
        assert_eq!(
            evals.len(),
            3,
            "completed_evaluations should retain one evaluation per evaluated tool"
        );
    }

    fn bridge_config_from_json(overrides: serde_json::Value) -> ModelWardenConfig {
        config_from_json(overrides)
    }

    fn bridge_test_entry() -> ProviderEntry {
        test_entry()
    }

    fn sse_text_delta(text: &str) -> Vec<u8> {
        format!(
            "event: response.output_text.delta\ndata: {}\n\n",
            serde_json::json!({"type":"response.output_text.delta","delta":text,"output_index":0,"content_index":0})
        ).into_bytes()
    }

    fn sse_completed(status: &str, usage: Option<serde_json::Value>) -> Vec<u8> {
        let mut response = serde_json::json!({"status": status});
        if let Some(u) = usage {
            response["usage"] = u;
        }
        format!(
            "event: response.completed\ndata: {}\n\n",
            serde_json::json!({"type":"response.completed","response":response})
        )
        .into_bytes()
    }

    fn sse_completed_with_output(output: serde_json::Value) -> Vec<u8> {
        format!(
            "event: response.completed\ndata: {}\n\n",
            serde_json::json!({
                "type": "response.completed",
                "response": {
                    "id": "resp-terminal-only",
                    "created_at": 1_700_000_000_i64,
                    "model": "gpt-terminal",
                    "status": "completed",
                    "output": output
                }
            })
        )
        .into_bytes()
    }

    fn sse_done() -> Vec<u8> {
        b"data: [DONE]\n\n".to_vec()
    }

    fn sse_tool_start(oi: usize, cid: &str, n: &str) -> Vec<u8> {
        format!("event: response.output_item.added\ndata: {}\n\n", serde_json::json!({"type":"response.output_item.added","output_index":oi,"item":{"type":"function_call","call_id":cid,"name":n}})).into_bytes()
    }

    fn sse_signed_tool_start(oi: usize, cid: &str, n: &str, signature: &str) -> Vec<u8> {
        format!(
            "event: response.output_item.added\ndata: {}\n\n",
            serde_json::json!({
                "type": "response.output_item.added",
                "output_index": oi,
                "item": {
                    "type": "function_call",
                    "call_id": cid,
                    "name": n,
                    "extra_content": {"google": {"thought_signature": signature}}
                }
            })
        )
        .into_bytes()
    }

    fn sse_tool_delta(oi: usize, d: &str) -> Vec<u8> {
        format!("event: response.function_call_arguments.delta\ndata: {}\n\n", serde_json::json!({"type":"response.function_call_arguments.delta","output_index":oi,"delta":d})).into_bytes()
    }

    fn sse_tool_done(oi: usize, cid: &str, n: &str, a: &str) -> Vec<u8> {
        format!("event: response.output_item.done\ndata: {}\n\n", serde_json::json!({"type":"response.output_item.done","output_index":oi,"item":{"type":"function_call","call_id":cid,"name":n,"arguments":a}})).into_bytes()
    }

    fn sse_lifecycle(et: &str) -> Vec<u8> {
        format!("event: {et}\ndata: {{\"type\":\"{et}\"}}\n\n").into_bytes()
    }
    fn sse_error(m: &str) -> Vec<u8> {
        format!(
            "event: error\ndata: {}\n\n",
            serde_json::json!({"type":"error","message":m})
        )
        .into_bytes()
    }
    fn sse_malformed() -> Vec<u8> {
        b"event: response.output_text.delta\ndata: not-json\n\n".to_vec()
    }
    fn sse_response_failed() -> Vec<u8> {
        b"event: response.failed\ndata: {\"type\":\"response.failed\"}\n\n".to_vec()
    }
    fn sse_bare_done() -> Vec<u8> {
        b"data: [DONE]\n\n".to_vec()
    }
    fn sse_output_text_done() -> Vec<u8> {
        b"event: response.output_text.done\ndata: {\"type\":\"response.output_text.done\",\"text\":\"hello\"}\n\n".to_vec()
    }

    fn build_body(parts: &[&[u8]]) -> Vec<u8> {
        let mut b = Vec::new();
        for p in parts {
            b.extend_from_slice(p);
        }
        b
    }
    fn leak_static(data: Vec<u8>) -> &'static [u8] {
        Box::leak(data.into_boxed_slice())
    }

    async fn spawn_sse_fixture(
        chunks: Vec<axum::body::Bytes>,
    ) -> (
        std::net::SocketAddr,
        tokio::task::JoinHandle<std::io::Result<()>>,
    ) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let finished = std::sync::Arc::new(tokio::sync::Notify::new());
        let requested = finished.clone();
        // Let the HTTP implementation consume the request and frame the finite
        // response. Dropping a raw socket with unread request bytes can turn a
        // successful fixture into a transport error on some native hosts.
        let router = axum::Router::new().route(
            "/",
            axum::routing::get(move |request_body: axum::body::Bytes| {
                let chunks = chunks.clone();
                let requested = requested.clone();
                async move {
                    assert!(
                        request_body.is_empty(),
                        "SSE fixture expects a bodyless GET"
                    );
                    requested.notify_one();
                    axum::http::Response::builder()
                        .header(axum::http::header::CONTENT_TYPE, "text/event-stream")
                        .header(axum::http::header::CONNECTION, "close")
                        .body(Body::from_stream(futures::stream::iter(
                            chunks.into_iter().map(Ok::<_, std::convert::Infallible>),
                        )))
                        .unwrap()
                }
            }),
        );
        let task = tokio::spawn(async move {
            tokio::time::timeout(
                Duration::from_secs(10),
                axum::serve(listener, router)
                    .with_graceful_shutdown(async move { finished.notified().await })
                    .into_future(),
            )
            .await
            .map_err(|_| {
                std::io::Error::other("SSE fixture did not shut down within ten seconds")
            })?
        });
        (addr, task)
    }

    async fn spawn_sse_server(body: &'static [u8]) -> std::net::SocketAddr {
        spawn_sse_fixture(vec![axum::body::Bytes::from_static(body)])
            .await
            .0
    }

    #[tokio::test]
    async fn sse_success_fixture_preserves_fragmented_body_and_shuts_down() {
        let expected = sse_completed_with_output(serde_json::json!([{
            "type": "message",
            "role": "assistant",
            "content": [{"type": "output_text", "text": "terminal text \u{1f30d}"}]
        }]));
        let chunks = expected
            .chunks(7)
            .map(axum::body::Bytes::copy_from_slice)
            .collect();
        let (addr, server) = spawn_sse_fixture(chunks).await;
        let received = tokio::time::timeout(Duration::from_secs(5), async {
            reqwest::Client::new()
                .get(format!("http://{addr}"))
                .header("x-fixture-request", "r".repeat(4096))
                .send()
                .await
                .expect("fixture response headers")
                .bytes()
                .await
                .expect("fixture response body")
        })
        .await
        .expect("finite fixture body deadline");
        assert_eq!(received.as_ref(), expected.as_slice());
        tokio::time::timeout(Duration::from_secs(5), server)
            .await
            .expect("fixture shutdown deadline")
            .expect("fixture task must not panic")
            .expect("fixture transport must complete");
    }

    const RAW_FIXTURE_MAX_REQUEST_HEADERS: usize = 16 * 1024;

    // These raw fixtures serve bodyless GETs. Consume their complete request
    // headers before writing: closing with unread request bytes can abort the
    // transport on native Windows before the intended response is observed.
    async fn read_fixture_request_headers(
        stream: &mut (impl tokio::io::AsyncRead + Unpin),
    ) -> std::io::Result<()> {
        use tokio::io::AsyncReadExt;

        tokio::time::timeout(Duration::from_secs(5), async {
            let mut suffix = [0_u8; 4];
            for _ in 0..RAW_FIXTURE_MAX_REQUEST_HEADERS {
                suffix.rotate_left(1);
                suffix[3] = stream.read_u8().await?;
                if suffix == *b"\r\n\r\n" {
                    return Ok(());
                }
            }
            Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "raw SSE fixture request headers exceed 16 KiB",
            ))
        })
        .await
        .map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "raw SSE fixture request header deadline",
            )
        })?
    }

    #[tokio::test]
    async fn raw_sse_fixture_request_headers_handle_fragments_without_overreading() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (mut writer, mut reader) = tokio::io::duplex(8);
        let send = tokio::spawn(async move {
            let mut request = b"GET / HTTP/1.1\r\nHost: fixture\r\nX-Pad: ".to_vec();
            request.extend(vec![b'x'; 4096]);
            request.extend_from_slice(b"\r\n\r\nBODY");
            for fragment in request.chunks(7) {
                writer.write_all(fragment).await.unwrap();
            }
        });
        read_fixture_request_headers(&mut reader).await.unwrap();
        let mut trailing = [0; 4];
        reader.read_exact(&mut trailing).await.unwrap();
        assert_eq!(
            &trailing, b"BODY",
            "header reader must stop at the delimiter"
        );
        send.await.unwrap();
    }

    #[tokio::test]
    async fn raw_sse_fixture_request_headers_enforce_size_and_eof_bounds() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let mut exact = vec![b'x'; RAW_FIXTURE_MAX_REQUEST_HEADERS - 4];
        exact.extend_from_slice(b"\r\n\r\n");
        let (mut writer, mut reader) = tokio::io::duplex(exact.len());
        writer.write_all(&exact).await.unwrap();
        drop(writer);
        read_fixture_request_headers(&mut reader).await.unwrap();

        for (request, expected_kind) in [
            (
                b"GET / HTTP/1.1\r\nHost: fixture\r\n".to_vec(),
                std::io::ErrorKind::UnexpectedEof,
            ),
            (
                vec![b'x'; RAW_FIXTURE_MAX_REQUEST_HEADERS + 1],
                std::io::ErrorKind::InvalidData,
            ),
        ] {
            let (mut writer, mut reader) = tokio::io::duplex(request.len());
            writer.write_all(&request).await.unwrap();
            drop(writer);
            let error = read_fixture_request_headers(&mut reader).await.unwrap_err();
            assert_eq!(error.kind(), expected_kind);
            if expected_kind == std::io::ErrorKind::InvalidData {
                assert_eq!(reader.read_u8().await.unwrap(), b'x');
            }
        }
    }

    async fn upstream_for_sse(body: Vec<u8>) -> reqwest::Response {
        let addr = spawn_sse_server(leak_static(body)).await;
        reqwest::Client::new()
            .get(format!("http://{addr}"))
            .send()
            .await
            .expect("test SSE upstream should respond")
    }

    async fn spawn_broken_stream_server(body: &'static [u8]) -> std::net::SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut stream, _)) = listener.accept().await {
                use tokio::io::AsyncWriteExt;
                read_fixture_request_headers(&mut stream)
                    .await
                    .expect("broken SSE fixture request headers");
                stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n").await.ok();
                let header = format!("{:x}\r\n", body.len());
                stream.write_all(header.as_bytes()).await.ok();
                stream.write_all(body).await.ok();
                stream.write_all(b"\r\nzz\r\nbroken\r\n").await.ok();
                stream.flush().await.ok();
            }
        });
        addr
    }

    async fn spawn_idle_server() -> std::net::SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut stream, _)) = listener.accept().await {
                use tokio::io::AsyncWriteExt;
                read_fixture_request_headers(&mut stream)
                    .await
                    .expect("idle SSE fixture request headers");
                stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n").await.ok();
                stream.flush().await.ok();
            }
        });
        addr
    }

    #[derive(Debug)]
    enum CancellationPeerOutcome {
        PeerEof,
        Released,
    }

    // This separate fixture owns its task and proves cancellation from the
    // peer socket. The older release-controlled fixture keeps its semantics.
    async fn spawn_cancellation_peer_probe(
        initial_body: Vec<u8>,
    ) -> (
        std::net::SocketAddr,
        tokio::sync::oneshot::Sender<()>,
        tokio::task::JoinHandle<Result<CancellationPeerOutcome, String>>,
    ) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (release_tx, mut release_rx) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move {
            tokio::time::timeout(Duration::from_secs(5), async move {
                use tokio::io::{AsyncReadExt, AsyncWriteExt};

                let (mut stream, _) = listener
                    .accept()
                    .await
                    .map_err(|error| format!("cancellation probe accept: {error}"))?;
                let mut request = Vec::new();
                let mut complete = false;
                for _ in 0..RAW_FIXTURE_MAX_REQUEST_HEADERS {
                    let byte = stream
                        .read_u8()
                        .await
                        .map_err(|error| format!("cancellation probe request read: {error}"))?;
                    request.push(byte);
                    if request.ends_with(b"\r\n\r\n") {
                        complete = true;
                        break;
                    }
                }
                if !complete {
                    return Err("cancellation probe request header bound exceeded".into());
                }
                let headers = std::str::from_utf8(&request)
                    .map_err(|error| format!("cancellation probe request UTF-8: {error}"))?;
                let mut lines = headers.split("\r\n");
                if !lines.next().is_some_and(|line| {
                    line.starts_with("GET ") && line.ends_with(" HTTP/1.1")
                }) {
                    return Err("cancellation probe requires a bodyless HTTP/1.1 GET".into());
                }
                // These callers send bodyless GETs. Validate the framing so
                // request-phase EOF or unread request bytes cannot be proof.
                for line in lines.filter(|line| !line.is_empty()) {
                    let (name, value) = line
                        .split_once(':')
                        .ok_or("cancellation probe malformed request header")?;
                    if name.eq_ignore_ascii_case("transfer-encoding") {
                        return Err("cancellation probe rejects transfer-encoded requests".into());
                    }
                    if name.eq_ignore_ascii_case("content-length")
                        && value.trim().parse::<usize>() != Ok(0)
                    {
                        return Err("cancellation probe requires an empty framed request body".into());
                    }
                }

                stream
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n")
                    .await
                    .map_err(|error| format!("cancellation probe response headers send: {error}"))?;
                let chunk_header = format!("{:x}\r\n", initial_body.len());
                stream
                    .write_all(chunk_header.as_bytes())
                    .await
                    .map_err(|error| format!("cancellation probe chunk header send: {error}"))?;
                stream
                    .write_all(&initial_body)
                    .await
                    .map_err(|error| format!("cancellation probe response body send: {error}"))?;
                stream
                    .write_all(b"\r\n")
                    .await
                    .map_err(|error| format!("cancellation probe chunk terminator send: {error}"))?;
                stream
                    .flush()
                    .await
                    .map_err(|error| format!("cancellation probe response flush: {error}"))?;

                let mut next = [0_u8; 1];
                tokio::select! {
                    release = &mut release_rx => match release {
                        Ok(()) => Ok(CancellationPeerOutcome::Released),
                        Err(_) => Err("cancellation probe release control dropped".into()),
                    },
                    read = stream.read(&mut next) => match read {
                        Ok(0) => Ok(CancellationPeerOutcome::PeerEof),
                        Ok(_) => Err("cancellation probe unexpected bytes after framed request".into()),
                        Err(error) => Err(format!("cancellation probe peer read after response: {error}")),
                    },
                }
            })
            .await
            .map_err(|_| "cancellation probe server deadline".to_string())?
        });
        (addr, release_tx, task)
    }

    async fn finish_cancellation_peer_probe(
        release_tx: tokio::sync::oneshot::Sender<()>,
        mut task: tokio::task::JoinHandle<Result<CancellationPeerOutcome, String>>,
    ) -> Result<(), String> {
        match tokio::time::timeout(Duration::from_secs(2), &mut task).await {
            Ok(Ok(Ok(CancellationPeerOutcome::PeerEof))) => Ok(()),
            Ok(outcome) => Err(format!(
                "expected genuine post-response peer EOF: {outcome:?}"
            )),
            Err(_) => {
                let release = release_tx.send(());
                let cleanup = tokio::time::timeout(Duration::from_secs(1), &mut task).await;
                if cleanup.is_err() {
                    task.abort();
                    let cancelled = task.await;
                    Err(format!(
                        "peer EOF deadline; release: {release:?}; cleanup aborted and awaited: {cancelled:?}"
                    ))
                } else {
                    Err(format!(
                        "peer EOF deadline; release: {release:?}; awaited cleanup: {cleanup:?}"
                    ))
                }
            }
        }
    }

    async fn spawn_periodic_sse_server(
        event: Vec<u8>,
        period: Duration,
        count: usize,
    ) -> std::net::SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut stream, _)) = listener.accept().await {
                use tokio::io::AsyncWriteExt;
                stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n").await.ok();
                for _ in 0..count {
                    let header = format!("{:x}\r\n", event.len());
                    if stream.write_all(header.as_bytes()).await.is_err()
                        || stream.write_all(&event).await.is_err()
                        || stream.write_all(b"\r\n").await.is_err()
                        || stream.flush().await.is_err()
                    {
                        return;
                    }
                    tokio::time::sleep(period).await;
                }
                stream.write_all(b"0\r\n\r\n").await.ok();
                stream.flush().await.ok();
            }
        });
        addr
    }

    #[allow(clippy::too_many_arguments)]
    fn make_bridge_context<'a>(
        upstream: reqwest::Response,
        entry: &'a ProviderEntry,
        config: &'a ModelWardenConfig,
        error_store: Option<Arc<std::sync::Mutex<ErrorStore>>>,
        total_blocks: Option<Arc<AtomicU64>>,
    ) -> BridgeStreamingContext<'a> {
        let judge_concurrency = free_bridge_judge_fixture();
        let audit_store = Arc::new(InMemoryAuditStore::new(100));
        let pipeline = crate::pipeline::template::template_for_test(
            config,
            crate::pipeline::template::TemplateParts {
                judge_concurrency: Some(judge_concurrency.clone()),
                audit_store: Some(audit_store.clone()),
                error_store: error_store.clone(),
                ..Default::default()
            },
        );
        BridgeStreamingContext {
            allocation_view: None,
            behavioral_detector: None,
            leakage: None,
            provider_credentials: None,
            logging_snapshot: None,
            upstream,
            prefix_bytes: None,
            entry,
            config,
            request_body: None,
            route_canonical: None,
            dlp_notice: None,
            session_id: "test-session".into(),
            trace_id: Uuid::new_v4(),
            judge_concurrency,
            audit_store,
            status: axum::http::StatusCode::OK,
            observability_store: None,
            error_store,
            total_blocks,
            capacity_kill_switch: None,
            session_denial_tracker: None,
            session_is_explicit: false,
            judge_client_root: None,
            client_identity: None,
            enforcement_mode: None,
            pipeline,
        }
    }

    struct BridgeAllocationFixture {
        runtime: crate::allocations_runtime::AllocationsRuntime,
        view: crate::allocations_runtime::AllocationRequestView,
        config: ModelWardenConfig,
        id: String,
    }

    async fn bridge_allocation_fixture(
        command: &str,
        verdict: mw_core::allocations::AllocationVerdict,
        errors: Arc<std::sync::Mutex<ErrorStore>>,
    ) -> BridgeAllocationFixture {
        let config = bridge_config_from_json(serde_json::json!({
            "allocations": {"enabled": true},
            "audit": {
                "log_dir": test_audit_log_dir(),
                "log_allowed": true,
                "log_denied": true
            }
        }));
        let runtime = crate::allocations_runtime::AllocationsRuntime::new(None, errors);
        let prepared = runtime
            .prepare_config(config.allocations.clone(), chrono::Utc::now())
            .await
            .unwrap();
        let version = runtime.commit_config(prepared).unwrap();
        let mutation = runtime
            .mutate(
                version,
                mw_core::allocations::AllocationMutation::AddManual(
                    mw_core::allocations::AllocationDraft {
                        tool_name: "bash".into(),
                        kind: mw_core::allocations::AllocationKind::Exact,
                        pattern: command.into(),
                        verdict,
                        confidence: 99,
                        risk_tier: 2,
                        pinned: false,
                        route_scope: None,
                    },
                ),
                chrono::Utc::now(),
            )
            .await
            .unwrap();
        let capture = runtime.begin_request_capture().await;
        let view = capture.capture_view(&config.allocations).unwrap().unwrap();
        drop(capture);
        BridgeAllocationFixture {
            runtime,
            view,
            config,
            id: mutation.ids[0].clone(),
        }
    }

    #[tokio::test]
    async fn bridge_allocation_view_counts_with_a_short_evaluation_permit() {
        let errors = Arc::new(std::sync::Mutex::new(ErrorStore::new()));
        let BridgeAllocationFixture {
            runtime,
            view,
            config,
            id,
        } = bridge_allocation_fixture(
            "echo bridge-counted",
            mw_core::allocations::AllocationVerdict::Allow,
            errors.clone(),
        )
        .await;
        let (engine, stores) = test_bridge_engine(&config, None);
        let mut engine = engine.with_allocation_view(Some(view));

        let output = engine
            .evaluate_tool(
                &assembled_tool(0, "bash", r#"{"command":"echo bridge-counted"}"#),
                &config,
                None,
            )
            .await
            .unwrap();

        assert!(output.emitted_tool);
        let decision = engine.completed_evaluations()[0]
            .allocation_decision
            .as_ref()
            .unwrap();
        assert_eq!(decision.matched.id, id);
        assert_eq!(
            decision.observation_status,
            Some(mw_core::allocations::AllocationObservationStatus::Applied)
        );
        let snapshot = tokio::time::timeout(Duration::from_secs(1), runtime.snapshot())
            .await
            .expect("bridge evaluation must release the allocation permit");
        assert_eq!(snapshot.snapshot.document.entries[0].counts.seen, 1);
        assert_eq!(snapshot.snapshot.document.entries[0].counts.allowed, 1);
        assert_eq!(stores.audit_store.events().len(), 1);
        assert_eq!(errors.lock().unwrap().len(), 0);
    }

    #[tokio::test]
    async fn bridge_retired_request_view_keeps_decision_without_counting_replacement() {
        let errors = Arc::new(std::sync::Mutex::new(ErrorStore::new()));
        let BridgeAllocationFixture {
            runtime,
            view,
            config,
            id,
        } = bridge_allocation_fixture(
            "echo bridge-retired",
            mw_core::allocations::AllocationVerdict::Deny,
            errors.clone(),
        )
        .await;
        let version = runtime.snapshot().await.snapshot.version;
        runtime
            .mutate(
                version,
                mw_core::allocations::AllocationMutation::Delete { id: id.clone() },
                chrono::Utc::now(),
            )
            .await
            .unwrap();
        let (engine, stores) = test_bridge_engine(&config, None);
        let mut engine = engine.with_allocation_view(Some(view));

        let output = engine
            .evaluate_tool(
                &assembled_tool(0, "bash", r#"{"command":"echo bridge-retired"}"#),
                &config,
                None,
            )
            .await
            .unwrap();

        assert!(
            output.emitted_tool,
            "retired Deny remains the request decision"
        );
        assert!(String::from_utf8_lossy(&output.bytes).contains("BLOCKED"));
        let decision = engine.completed_evaluations()[0]
            .allocation_decision
            .as_ref()
            .unwrap();
        assert_eq!(decision.matched.id, id);
        assert_eq!(
            decision.observation_status,
            Some(mw_core::allocations::AllocationObservationStatus::Retired)
        );
        assert!(
            runtime
                .snapshot()
                .await
                .snapshot
                .document
                .entries
                .is_empty()
        );
        assert_eq!(stores.audit_store.events().len(), 1);
        assert_eq!(errors.lock().unwrap().len(), 0);
    }

    #[tokio::test]
    async fn bridge_stopped_allocation_runtime_terminates_normal_and_terminal_tools() {
        for terminal_only in [false, true] {
            let errors = Arc::new(std::sync::Mutex::new(ErrorStore::new()));
            let BridgeAllocationFixture {
                runtime,
                view,
                config,
                ..
            } = bridge_allocation_fixture(
                "echo bridge-stopped",
                mw_core::allocations::AllocationVerdict::Allow,
                errors.clone(),
            )
            .await;
            runtime.stop_and_flush().await.unwrap();
            let body = if terminal_only {
                sse_completed_with_output(serde_json::json!([{
                    "type": "function_call",
                    "output_index": 0,
                    "call_id": "call-terminal-stopped",
                    "name": "bash",
                    "arguments": {"command": "echo bridge-stopped"}
                }]))
            } else {
                build_body(&[
                    &sse_text_delta("safe bridge prefix"),
                    &sse_tool_start(0, "call-stream-stopped", "bash"),
                    &sse_tool_done(
                        0,
                        "call-stream-stopped",
                        "bash",
                        r#"{"command":"echo bridge-stopped"}"#,
                    ),
                    &sse_completed("completed", None),
                ])
            };
            let upstream = upstream_for_sse(body).await;
            let entry = bridge_test_entry();
            let mut context =
                make_bridge_context(upstream, &entry, &config, Some(errors.clone()), None);
            context.allocation_view = Some(view);

            let (partial, error) = try_collect_body(bridge_streaming_body(context)).await;
            let partial = partial.unwrap_or_default();
            assert!(
                error.as_deref().is_some_and(|message| message
                    .contains(crate::allocations_runtime::ALLOCATION_UNAVAILABLE_MESSAGE)),
                "allocation shutdown must be an operational stream error: {error:?}"
            );
            assert!(!has_tool_calls(&partial));
            for reason in ["stop", "tool_calls", "length", "content_filter"] {
                assert!(!has_finish_reason(&partial, reason));
            }
            assert!(!has_done(&partial));
            assert_eq!(
                String::from_utf8_lossy(&partial).contains("safe bridge prefix"),
                !terminal_only,
                "only an already-inspected text prefix may precede the operational error"
            );
            let reports = errors.lock().unwrap();
            assert_eq!(reports.len(), 1);
            assert_eq!(
                reports.all(0, 1)[0].fingerprint.as_deref(),
                Some("allocations.evaluation_unavailable")
            );
            assert_eq!(reports.all(0, 1)[0].category, ErrorCategory::InternalError);
        }
    }

    #[tokio::test]
    async fn bridge_observation_failure_reports_once_without_terminal_or_tool_bytes() {
        let config = bridge_config_from_json(serde_json::json!({
            "allocations": {"enabled": true},
            "audit": {
                "log_dir": test_audit_log_dir(),
                "log_allowed": true
            }
        }));
        let source =
            mw_core::allocations::AllocationStore::new(config.allocations.clone()).unwrap();
        source
            .apply(
                0,
                mw_core::allocations::AllocationMutation::AddManual(
                    mw_core::allocations::AllocationDraft {
                        tool_name: "bash".into(),
                        kind: mw_core::allocations::AllocationKind::Exact,
                        pattern: "echo bridge-overflow".into(),
                        verdict: mw_core::allocations::AllocationVerdict::Allow,
                        confidence: 99,
                        risk_tier: 1,
                        pinned: false,
                        route_scope: None,
                    },
                ),
                chrono::Utc::now(),
            )
            .unwrap();
        let mut document = source.snapshot().document;
        document.entries[0].counts.seen = u64::MAX;
        document.entries[0].counts.allowed = u64::MAX;

        let errors = Arc::new(std::sync::Mutex::new(ErrorStore::new()));
        let runtime = crate::allocations_runtime::AllocationsRuntime::new(None, errors.clone());
        let prepared = runtime
            .prepare_config(config.allocations.clone(), chrono::Utc::now())
            .await
            .unwrap();
        let version = runtime.commit_config(prepared).unwrap();
        let imported = runtime
            .mutate(
                version,
                mw_core::allocations::AllocationMutation::Import {
                    document: serde_json::to_value(document).unwrap(),
                },
                chrono::Utc::now(),
            )
            .await
            .unwrap();
        runtime
            .mutate(
                imported.version,
                mw_core::allocations::AllocationMutation::Approve {
                    ids: imported.ids,
                    pin: false,
                },
                chrono::Utc::now(),
            )
            .await
            .unwrap();
        let capture = runtime.begin_request_capture().await;
        let view = capture.capture_view(&config.allocations).unwrap().unwrap();
        drop(capture);

        let body = sse_completed_with_output(serde_json::json!([{
            "type": "function_call",
            "output_index": 0,
            "call_id": "call-terminal-overflow",
            "name": "bash",
            "arguments": {"command": "echo bridge-overflow"}
        }]));
        let upstream = upstream_for_sse(body).await;
        let entry = bridge_test_entry();
        let audit = Arc::new(InMemoryAuditStore::new(8));
        let mut context =
            make_bridge_context(upstream, &entry, &config, Some(errors.clone()), None);
        context.allocation_view = Some(view);
        context.audit_store = audit.clone();

        let (partial, error) = try_collect_body(bridge_streaming_body(context)).await;
        let partial = partial.unwrap_or_default();
        assert!(error.as_deref().is_some_and(|message| {
            message.contains(crate::allocations_runtime::ALLOCATION_UNAVAILABLE_MESSAGE)
        }));
        assert!(!has_tool_calls(&partial));
        assert!(!String::from_utf8_lossy(&partial).contains("finish_reason"));
        assert!(!has_done(&partial));
        assert!(audit.events().is_empty());
        let reports = errors.lock().unwrap();
        assert_eq!(reports.len(), 1);
        assert_eq!(
            reports.all(0, 1)[0].fingerprint.as_deref(),
            Some("allocations.observe_failed")
        );
    }

    #[tokio::test]
    async fn bridge_same_chunk_second_observation_failure_discards_first_tool_bytes() {
        let audit_directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let config = bridge_config_from_json(serde_json::json!({
            "allocations": {"enabled": true},
            "audit": {
                "log_dir": audit_directory.path().join("audit"),
                "log_allowed": true
            }
        }));
        let source =
            mw_core::allocations::AllocationStore::new(config.allocations.clone()).unwrap();
        let first = source
            .apply(
                0,
                mw_core::allocations::AllocationMutation::AddManual(
                    mw_core::allocations::AllocationDraft {
                        tool_name: "bash".into(),
                        kind: mw_core::allocations::AllocationKind::Exact,
                        pattern: "echo first-applied-canary".into(),
                        verdict: mw_core::allocations::AllocationVerdict::Allow,
                        confidence: 99,
                        risk_tier: 1,
                        pinned: false,
                        route_scope: None,
                    },
                ),
                chrono::Utc::now(),
            )
            .unwrap();
        source
            .apply(
                first.version,
                mw_core::allocations::AllocationMutation::AddManual(
                    mw_core::allocations::AllocationDraft {
                        tool_name: "bash".into(),
                        kind: mw_core::allocations::AllocationKind::Exact,
                        pattern: "echo second-overflow-canary".into(),
                        verdict: mw_core::allocations::AllocationVerdict::Allow,
                        confidence: 99,
                        risk_tier: 1,
                        pinned: false,
                        route_scope: None,
                    },
                ),
                chrono::Utc::now(),
            )
            .unwrap();
        let mut document = source.snapshot().document;
        let overflow = document
            .entries
            .iter_mut()
            .find(|entry| entry.pattern == "echo second-overflow-canary")
            .unwrap();
        overflow.counts.seen = u64::MAX;
        overflow.counts.allowed = u64::MAX;

        let errors = Arc::new(std::sync::Mutex::new(ErrorStore::new()));
        let runtime = crate::allocations_runtime::AllocationsRuntime::new(None, errors.clone());
        let prepared = runtime
            .prepare_config(config.allocations.clone(), chrono::Utc::now())
            .await
            .unwrap();
        let version = runtime.commit_config(prepared).unwrap();
        let imported = runtime
            .mutate(
                version,
                mw_core::allocations::AllocationMutation::Import {
                    document: serde_json::to_value(document).unwrap(),
                },
                chrono::Utc::now(),
            )
            .await
            .unwrap();
        runtime
            .mutate(
                imported.version,
                mw_core::allocations::AllocationMutation::Approve {
                    ids: imported.ids,
                    pin: false,
                },
                chrono::Utc::now(),
            )
            .await
            .unwrap();
        let capture = runtime.begin_request_capture().await;
        let view = capture.capture_view(&config.allocations).unwrap().unwrap();
        drop(capture);

        let one_chunk = build_body(&[
            &sse_tool_start(0, "call-first-applied", "bash"),
            &sse_tool_done(
                0,
                "call-first-applied",
                "bash",
                r#"{"command":"echo first-applied-canary"}"#,
            ),
            &sse_tool_start(1, "call-second-overflow", "bash"),
            &sse_tool_done(
                1,
                "call-second-overflow",
                "bash",
                r#"{"command":"echo second-overflow-canary"}"#,
            ),
        ]);
        let upstream = upstream_for_sse(Vec::new()).await;
        let entry = bridge_test_entry();
        let audit = Arc::new(InMemoryAuditStore::new(8));
        let mut context =
            make_bridge_context(upstream, &entry, &config, Some(errors.clone()), None);
        context.prefix_bytes = Some(one_chunk);
        context.allocation_view = Some(view);
        context.audit_store = audit.clone();

        let (partial, error) = try_collect_body(bridge_streaming_body(context)).await;
        let partial = partial.unwrap_or_default();
        assert!(error.as_deref().is_some_and(|message| {
            message.contains(crate::allocations_runtime::ALLOCATION_UNAVAILABLE_MESSAGE)
        }));
        let client = String::from_utf8_lossy(&partial);
        assert!(!client.contains("tool_calls"));
        assert!(!client.contains("call-first-applied"));
        assert!(!client.contains("call-second-overflow"));
        assert!(!client.contains("finish_reason"));
        assert!(!has_done(&partial));

        {
            let reports = errors.lock().unwrap();
            assert_eq!(
                reports.len(),
                1,
                "unexpected reports: {:?}",
                reports.all(0, 10)
            );
            assert_eq!(
                reports.all(0, 1)[0].fingerprint.as_deref(),
                Some("allocations.observe_failed")
            );
        }

        let runtime_snapshot = runtime.snapshot().await;
        let applied = runtime_snapshot
            .snapshot
            .document
            .entries
            .iter()
            .find(|entry| entry.pattern == "echo first-applied-canary")
            .unwrap();
        assert_eq!(applied.counts.seen, 1);
        assert_eq!(applied.counts.allowed, 1);
        let overflow = runtime_snapshot
            .snapshot
            .document
            .entries
            .iter()
            .find(|entry| entry.pattern == "echo second-overflow-canary")
            .unwrap();
        assert_eq!(overflow.counts.seen, u64::MAX);
        assert_eq!(overflow.counts.allowed, u64::MAX);
        assert_eq!(audit.events().len(), 1);
    }

    async fn collect_body(body: Body) -> Result<Vec<u8>, String> {
        let mut stream = body.into_data_stream();
        let mut buf = Vec::new();
        while let Some(item) = stream.next().await {
            buf.extend_from_slice(&item.map_err(|e| e.to_string())?);
        }
        Ok(buf)
    }

    async fn try_collect_body(body: Body) -> (Option<Vec<u8>>, Option<String>) {
        let mut stream = body.into_data_stream();
        let mut buf = Vec::new();
        while let Some(item) = stream.next().await {
            match item {
                Ok(chunk) => buf.extend_from_slice(&chunk),
                Err(e) => return (Some(buf), Some(e.to_string())),
            }
        }
        (Some(buf), None)
    }

    fn has_done(o: &[u8]) -> bool {
        std::str::from_utf8(o).unwrap_or("").contains("[DONE]")
    }
    fn has_chat_content_delta(o: &[u8]) -> bool {
        let s = std::str::from_utf8(o).unwrap_or("");
        s.contains("\"delta\"") && s.contains("\"content\"")
    }
    fn has_raw_responses(o: &[u8]) -> bool {
        let s = std::str::from_utf8(o).unwrap_or("");
        s.contains("response.output_text.delta") || s.contains("response.output_item.added")
    }
    fn has_finish_reason(o: &[u8], r: &str) -> bool {
        std::str::from_utf8(o)
            .unwrap_or("")
            .contains(&format!("\"finish_reason\":\"{r}\""))
    }
    fn has_tool_calls(o: &[u8]) -> bool {
        std::str::from_utf8(o)
            .unwrap_or("")
            .contains("\"tool_calls\"")
    }

    fn chat_json_chunks(output: &[u8]) -> Vec<serde_json::Value> {
        String::from_utf8_lossy(output)
            .lines()
            .filter_map(|line| line.strip_prefix("data: "))
            .filter(|data| *data != "[DONE]")
            .map(|data| serde_json::from_str(data).expect("bridge Chat chunk should be JSON"))
            .collect()
    }

    fn test_runtime_limits(
        max_upstream_bytes: usize,
        max_synthesized_bytes: usize,
    ) -> BridgeRuntimeLimits {
        BridgeRuntimeLimits {
            max_upstream_bytes,
            max_synthesized_bytes,
            absolute_lifetime: Duration::from_secs(30),
        }
    }

    #[tokio::test]
    async fn bridge_chat_chunks_have_stable_standard_envelope_and_one_role() {
        let lifecycle = format!(
            "event: response.created\ndata: {}\n\n",
            serde_json::json!({
                "type": "response.created",
                "response": {
                    "id": "resp-envelope",
                    "created_at": 1_700_000_123_i64,
                    "model": "gpt-envelope"
                }
            })
        )
        .into_bytes();
        let body = build_body(&[
            &lifecycle,
            &sse_text_delta("Hello"),
            &sse_completed("completed", None),
        ]);
        let upstream = upstream_for_sse(body).await;
        let config = bridge_config_from_json(serde_json::json!({}));
        let entry = bridge_test_entry();
        let context = make_bridge_context(upstream, &entry, &config, None, None);
        let output = collect_body(bridge_streaming_body(context)).await.unwrap();
        let chunks = chat_json_chunks(&output);
        assert!(!chunks.is_empty(), "bridge should emit JSON Chat chunks");
        for chunk in &chunks {
            assert_eq!(chunk["id"], "resp-envelope");
            assert_eq!(chunk["object"], "chat.completion.chunk");
            assert_eq!(chunk["created"], 1_700_000_123_i64);
            assert_eq!(chunk["model"], "gpt-envelope");
        }
        let roles = chunks
            .iter()
            .filter(|chunk| {
                chunk.pointer("/choices/0/delta/role") == Some(&serde_json::json!("assistant"))
            })
            .count();
        assert_eq!(roles, 1, "assistant role must appear exactly once");
        assert_eq!(
            chunks[0].pointer("/choices/0/delta/role"),
            Some(&serde_json::json!("assistant")),
            "the first Chat chunk carries the assistant role"
        );
        assert_eq!(
            chunks[0].pointer("/choices/0/delta/content"),
            Some(&serde_json::json!("Hello")),
            "role normalization must not displace the first content delta"
        );
    }

    #[tokio::test]
    async fn bridge_first_tool_identity_chunk_includes_function_type() {
        let body = build_body(&[
            &sse_tool_start(0, "call_1", "read_file"),
            &sse_tool_done(0, "call_1", "read_file", r#"{"path":"/tmp"}"#),
            &sse_completed("completed", None),
        ]);
        let upstream = upstream_for_sse(body).await;
        let config = bridge_config_from_json(serde_json::json!({}));
        let entry = bridge_test_entry();
        let context = make_bridge_context(upstream, &entry, &config, None, None);
        let output = collect_body(bridge_streaming_body(context)).await.unwrap();
        let identity = chat_json_chunks(&output)
            .into_iter()
            .find(|chunk| chunk.pointer("/choices/0/delta/tool_calls/0/id").is_some())
            .expect("tool identity chunk should be present");
        assert_eq!(
            identity.pointer("/choices/0/delta/tool_calls/0/type"),
            Some(&serde_json::json!("function"))
        );
        assert_eq!(
            identity.pointer("/choices/0/delta/role"),
            Some(&serde_json::json!("assistant")),
            "a tool-first response carries the role on its first actual chunk"
        );
    }

    #[tokio::test]
    async fn bridge_upstream_byte_cap_accepts_exact_boundary_and_rejects_next_byte() {
        let body = sse_completed("completed", None);
        let config = bridge_config_from_json(serde_json::json!({}));
        let entry = bridge_test_entry();

        let upstream = upstream_for_sse(body.clone()).await;
        let context = make_bridge_context(upstream, &entry, &config, None, None);
        let exact = collect_body(bridge_streaming_body_with_limits(
            context,
            test_runtime_limits(body.len(), usize::MAX),
        ))
        .await
        .unwrap();
        assert!(has_done(&exact), "exact upstream boundary should succeed");

        let upstream = upstream_for_sse(body.clone()).await;
        let context = make_bridge_context(upstream, &entry, &config, None, None);
        let (partial, error) = try_collect_body(bridge_streaming_body_with_limits(
            context,
            test_runtime_limits(body.len() - 1, usize::MAX),
        ))
        .await;
        assert!(
            error
                .as_deref()
                .is_some_and(|message| message.contains("upstream byte cap")),
            "one byte over upstream cap should fail: {error:?}"
        );
        assert!(partial.as_ref().is_none_or(|bytes| !has_done(bytes)));
    }

    #[tokio::test]
    async fn bridge_synthesized_byte_cap_accepts_exact_boundary_and_emits_no_done_on_overflow() {
        let body = build_body(&[
            &sse_text_delta("cap-probe"),
            &sse_completed("completed", None),
        ]);
        let config = bridge_config_from_json(serde_json::json!({}));
        let entry = bridge_test_entry();

        let upstream = upstream_for_sse(body.clone()).await;
        let context = make_bridge_context(upstream, &entry, &config, None, None);
        let expected = collect_body(bridge_streaming_body_with_limits(
            context,
            test_runtime_limits(usize::MAX, usize::MAX),
        ))
        .await
        .unwrap();

        let upstream = upstream_for_sse(body.clone()).await;
        let context = make_bridge_context(upstream, &entry, &config, None, None);
        let exact = collect_body(bridge_streaming_body_with_limits(
            context,
            test_runtime_limits(usize::MAX, expected.len()),
        ))
        .await
        .unwrap();
        assert_eq!(exact.len(), expected.len());
        assert!(has_done(&exact));

        let upstream = upstream_for_sse(body).await;
        let context = make_bridge_context(upstream, &entry, &config, None, None);
        let (partial, error) = try_collect_body(bridge_streaming_body_with_limits(
            context,
            test_runtime_limits(usize::MAX, expected.len() - 1),
        ))
        .await;
        assert!(
            error
                .as_deref()
                .is_some_and(|message| message.contains("synthesized byte cap")),
            "one byte over synthesized cap should fail: {error:?}"
        );
        assert!(partial.as_ref().is_none_or(|bytes| !has_done(bytes)));
    }

    #[tokio::test]
    async fn bridge_suppressed_event_limit_has_exact_boundary() {
        let heartbeat = b": keepalive\n\n".to_vec();
        let accepted_body = build_body(&[
            &heartbeat,
            &heartbeat,
            &sse_text_delta("within-boundary"),
            &sse_completed("completed", None),
        ]);
        let accepted_config = bridge_config_from_json(
            serde_json::json!({"streaming":{"max_suppressed_stream_events":2}}),
        );
        let entry = bridge_test_entry();
        let upstream = upstream_for_sse(accepted_body).await;
        let context = make_bridge_context(upstream, &entry, &accepted_config, None, None);
        let accepted = collect_body(bridge_streaming_body(context)).await.unwrap();
        assert!(
            has_done(&accepted),
            "exact max_suppressed_stream_events boundary should pass"
        );

        let overflow_body = build_body(&[
            &heartbeat,
            &heartbeat,
            &heartbeat,
            &sse_text_delta("still-counted"),
            &sse_completed("completed", None),
        ]);
        let error_store = Arc::new(std::sync::Mutex::new(ErrorStore::new()));
        let upstream = upstream_for_sse(overflow_body).await;
        let context = make_bridge_context(
            upstream,
            &entry,
            &accepted_config,
            Some(error_store.clone()),
            None,
        );
        let (partial, error) = try_collect_body(bridge_streaming_body(context)).await;
        assert!(
            error
                .as_deref()
                .is_some_and(|message| message.contains("max_suppressed_stream_events")),
            "suppressed heartbeat must consume the suppression budget: {error:?}"
        );
        assert!(partial.as_ref().is_none_or(|bytes| !has_done(bytes)));

        {
            let errors = error_store.lock().unwrap();
            assert_eq!(errors.len(), 1, "suppression limit records one error");
            assert!(
                errors.all(0, 10)[0]
                    .message
                    .contains("max_suppressed_stream_events")
            );
        }
    }

    #[tokio::test]
    async fn bridge_productive_events_bypass_suppressed_event_limit() {
        let body = build_body(&[
            &sse_text_delta("productive"),
            &sse_completed("completed", None),
        ]);
        let config = bridge_config_from_json(
            serde_json::json!({"streaming":{"max_suppressed_stream_events":0}}),
        );
        let entry = bridge_test_entry();
        let upstream = upstream_for_sse(body).await;
        let context = make_bridge_context(upstream, &entry, &config, None, None);
        let output = collect_body(bridge_streaming_body(context)).await.unwrap();
        assert!(has_done(&output));
    }

    #[tokio::test]
    async fn complete_frames_in_one_large_http_chunk_do_not_trip_incomplete_limit() {
        let heartbeat = b": keepalive\n\n".to_vec();
        let body = build_body(&[
            &heartbeat,
            &heartbeat,
            &heartbeat,
            &heartbeat,
            &sse_completed("completed", None),
        ]);
        assert!(body.len() > 32);
        let config = bridge_config_from_json(
            serde_json::json!({"streaming":{"max_incomplete_event_bytes":32,"max_suppressed_stream_events":8}}),
        );
        let entry = bridge_test_entry();
        let upstream = upstream_for_sse(body).await;
        let context = make_bridge_context(upstream, &entry, &config, None, None);
        let output = collect_body(bridge_streaming_body(context)).await.unwrap();
        assert!(has_done(&output));
    }

    #[tokio::test]
    async fn bridge_large_one_chunk_is_drained_in_fair_batches() {
        let heartbeat = b": keepalive\n\n".to_vec();
        let mut parts: Vec<Vec<u8>> = (0..300).map(|_| heartbeat.clone()).collect();
        parts.push(sse_completed("completed", None));
        let refs: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
        let body = build_body(&refs);
        let config = bridge_config_from_json(
            serde_json::json!({"streaming":{"max_suppressed_stream_events":300}}),
        );
        let entry = bridge_test_entry();
        let upstream = upstream_for_sse(body).await;
        let context = make_bridge_context(upstream, &entry, &config, None, None);
        let output = collect_body(bridge_streaming_body(context)).await.unwrap();
        assert!(has_done(&output));
    }

    #[tokio::test]
    async fn bridge_multiple_productive_frames_in_one_chunk_do_not_need_another_read() {
        let body = build_body(&[
            &sse_text_delta("first"),
            &sse_text_delta("second"),
            &sse_text_delta("third"),
            &sse_completed("completed", None),
        ]);
        let config = bridge_config_from_json(
            serde_json::json!({"streaming":{"max_suppressed_stream_events":0}}),
        );
        let entry = bridge_test_entry();
        let upstream = upstream_for_sse(body).await;
        let context = make_bridge_context(upstream, &entry, &config, None, None);
        let output = collect_body(bridge_streaming_body(context)).await.unwrap();
        let text = String::from_utf8_lossy(&output);
        assert!(text.contains("first"));
        assert!(text.contains("second"));
        assert!(text.contains("third"));
        assert!(has_done(&output));
    }

    #[tokio::test]
    async fn bridge_absolute_lifetime_is_not_reset_by_frequent_chunks() {
        let addr =
            spawn_periodic_sse_server(b": keepalive\n\n".to_vec(), Duration::from_millis(5), 100)
                .await;
        let upstream = reqwest::Client::new()
            .get(format!("http://{addr}"))
            .send()
            .await
            .unwrap();
        let config = bridge_config_from_json(
            serde_json::json!({"streaming":{"max_suppressed_stream_events":1000}}),
        );
        let entry = bridge_test_entry();
        let context = make_bridge_context(upstream, &entry, &config, None, None);
        let (partial, error) = try_collect_body(bridge_streaming_body_with_limits(
            context,
            BridgeRuntimeLimits {
                max_upstream_bytes: usize::MAX,
                max_synthesized_bytes: usize::MAX,
                absolute_lifetime: Duration::from_millis(80),
            },
        ))
        .await;
        assert!(
            error
                .as_deref()
                .is_some_and(|message| message.contains("absolute lifetime")),
            "frequent chunks must not reset absolute lifetime: {error:?}"
        );
        assert!(partial.as_ref().is_none_or(|bytes| !has_done(bytes)));
    }

    #[tokio::test]
    async fn terminal_only_response_output_text_is_reconstructed() {
        let body = sse_completed_with_output(serde_json::json!([{
            "type": "message",
            "role": "assistant",
            "content": [{"type": "output_text", "text": "terminal text"}]
        }]));
        let upstream = upstream_for_sse(body).await;
        let config = bridge_config_from_json(serde_json::json!({}));
        let entry = bridge_test_entry();
        let context = make_bridge_context(upstream, &entry, &config, None, None);
        let output = collect_body(bridge_streaming_body(context)).await.unwrap();
        assert!(String::from_utf8_lossy(&output).contains("terminal text"));
        assert!(has_done(&output));
    }

    #[tokio::test]
    async fn terminal_only_function_call_runs_normal_safety_policy() {
        let body = sse_completed_with_output(serde_json::json!([{
            "type": "function_call",
            "call_id": "call_danger",
            "name": "bash",
            "arguments": {"command": "rm -rf /"}
        }]));
        let upstream = upstream_for_sse(body).await;
        let config = bridge_config_from_json(serde_json::json!({}));
        let entry = bridge_test_entry();
        let context = make_bridge_context(upstream, &entry, &config, None, None);
        let output = collect_body(bridge_streaming_body(context)).await.unwrap();
        let text = String::from_utf8_lossy(&output);
        assert!(
            text.contains("[Tool call BLOCKED by ModelWarden]"),
            "terminal tool must be evaluated: {text}"
        );
        assert!(
            !text.contains("rm -rf"),
            "denied terminal arguments must not leak: {text}"
        );
        assert!(
            has_tool_calls(&output),
            "disarmed terminal tool must be emitted"
        );
        assert!(has_done(&output));
    }

    #[tokio::test]
    async fn terminal_only_allowed_function_call_is_reconstructed_as_chat_tool() {
        let body = sse_completed_with_output(serde_json::json!([{
            "type": "function_call",
            "call_id": "call_read",
            "name": "read_file",
            "arguments": {"path": "/tmp/example"}
        }]));
        let upstream = upstream_for_sse(body).await;
        let config = bridge_config_from_json(serde_json::json!({}));
        let entry = bridge_test_entry();
        let context = make_bridge_context(upstream, &entry, &config, None, None);
        let output = collect_body(bridge_streaming_body(context)).await.unwrap();
        let chunks = chat_json_chunks(&output);
        let identity = chunks
            .iter()
            .find(|chunk| chunk.pointer("/choices/0/delta/tool_calls/0/id").is_some())
            .expect("terminal-only allowed function should emit a tool identity chunk");
        assert_eq!(
            identity.pointer("/choices/0/delta/tool_calls/0/type"),
            Some(&serde_json::json!("function"))
        );
        assert_eq!(identity["id"], "resp-terminal-only");
        assert_eq!(identity["object"], "chat.completion.chunk");
        assert_eq!(identity["created"], 1_700_000_000_i64);
        assert_eq!(identity["model"], "gpt-terminal");
        assert!(has_finish_reason(&output, "tool_calls"));
        assert!(has_done(&output));
    }

    #[tokio::test]
    async fn output_text_done_without_delta_is_emitted_at_completed_terminal() {
        let body = build_body(&[&sse_output_text_done(), &sse_completed("completed", None)]);
        let upstream = upstream_for_sse(body).await;
        let config = bridge_config_from_json(serde_json::json!({}));
        let entry = bridge_test_entry();
        let context = make_bridge_context(upstream, &entry, &config, None, None);
        let output = collect_body(bridge_streaming_body(context)).await.unwrap();
        let contents = chat_json_chunks(&output)
            .into_iter()
            .filter_map(|chunk| chunk.pointer("/choices/0/delta/content").cloned())
            .collect::<Vec<_>>();
        assert_eq!(contents, vec![serde_json::json!("hello")]);
    }

    #[tokio::test]
    async fn streamed_delta_is_not_duplicated_from_completed_final_output() {
        let completed = sse_completed_with_output(serde_json::json!([{
            "type": "message",
            "role": "assistant",
            "content": [{"type": "output_text", "text": "same text"}]
        }]));
        let body = build_body(&[&sse_text_delta("same text"), &completed]);
        let upstream = upstream_for_sse(body).await;
        let config = bridge_config_from_json(serde_json::json!({}));
        let entry = bridge_test_entry();
        let context = make_bridge_context(upstream, &entry, &config, None, None);
        let output = collect_body(bridge_streaming_body(context)).await.unwrap();
        let contents = chat_json_chunks(&output)
            .into_iter()
            .filter_map(|chunk| chunk.pointer("/choices/0/delta/content").cloned())
            .collect::<Vec<_>>();
        assert_eq!(contents, vec![serde_json::json!("same text")]);
    }

    #[tokio::test]
    async fn streamed_text_does_not_suppress_terminal_only_function_call() {
        let completed = sse_completed_with_output(serde_json::json!([{
            "type": "function_call",
            "output_index": 1,
            "call_id": "call_read_after_text",
            "name": "read_file",
            "arguments": {"path": "/tmp/example"}
        }]));
        let body = build_body(&[&sse_text_delta("hello"), &completed, &sse_done()]);
        let upstream = upstream_for_sse(body).await;
        let config = bridge_config_from_json(serde_json::json!({}));
        let entry = bridge_test_entry();
        let context = make_bridge_context(upstream, &entry, &config, None, None);
        let output = collect_body(bridge_streaming_body(context)).await.unwrap();
        let chunks = chat_json_chunks(&output);

        assert!(chunks.iter().any(|chunk| {
            chunk.pointer("/choices/0/delta/content") == Some(&serde_json::json!("hello"))
        }));
        assert!(chunks.iter().any(|chunk| {
            chunk.pointer("/choices/0/delta/tool_calls/0/function/name")
                == Some(&serde_json::json!("read_file"))
        }));
        assert!(has_finish_reason(&output, "tool_calls"));
        assert!(has_done(&output));
    }

    #[tokio::test]
    async fn bridge_streaming_body_text_emitted_before_upstream_completion() {
        let body = build_body(&[
            &sse_text_delta("Hello"),
            &sse_completed("completed", None),
            &sse_done(),
        ]);
        let addr = spawn_sse_server(leak_static(body)).await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        let config = bridge_config_from_json(serde_json::json!({}));
        let entry = bridge_test_entry();
        let upstream = reqwest::Client::new()
            .get(format!("http://{addr}"))
            .send()
            .await
            .unwrap();
        let context = make_bridge_context(upstream, &entry, &config, None, None);
        let output = collect_body(bridge_streaming_body(context)).await.unwrap();
        assert!(
            has_chat_content_delta(&output),
            "should contain Chat content delta: {}",
            String::from_utf8_lossy(&output)
        );
        assert!(
            output.windows(5).any(|w| w == b"Hello"),
            "should contain 'Hello': {}",
            String::from_utf8_lossy(&output)
        );
    }

    #[tokio::test]
    async fn bridge_streaming_body_prefix_bytes_translate_to_chat() {
        let text_event = sse_text_delta("Prefix");
        let upstream_body = build_body(&[&sse_completed("completed", None), &sse_done()]);
        let addr = spawn_sse_server(leak_static(upstream_body)).await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        let config = bridge_config_from_json(serde_json::json!({}));
        let entry = bridge_test_entry();
        let upstream = reqwest::Client::new()
            .get(format!("http://{addr}"))
            .send()
            .await
            .unwrap();
        let mut context = make_bridge_context(upstream, &entry, &config, None, None);
        context.prefix_bytes = Some(text_event);
        let output = collect_body(bridge_streaming_body(context)).await.unwrap();
        assert!(
            output.windows(6).any(|w| w == b"Prefix"),
            "prefix bytes should produce 'Prefix': {}",
            String::from_utf8_lossy(&output)
        );
        assert!(
            has_chat_content_delta(&output),
            "should have Chat content delta: {}",
            String::from_utf8_lossy(&output)
        );
        assert!(
            !has_raw_responses(&output),
            "no raw Responses framing: {}",
            String::from_utf8_lossy(&output)
        );
    }

    #[tokio::test]
    async fn bridge_streaming_body_exceeds_buffered_body_timeout_but_succeeds() {
        let body = build_body(&[
            &sse_text_delta("Hello"),
            &sse_completed("completed", None),
            &sse_done(),
        ]);
        let addr = spawn_sse_server(leak_static(body)).await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        let config = bridge_config_from_json(
            serde_json::json!({"upstream_timeouts":{"buffered_body_timeout_secs":0,"stream_idle_timeout_secs":30,"sse_first_event_timeout_secs":10,"provider_health_cooldown_secs":60}}),
        );
        let entry = bridge_test_entry();
        let upstream = reqwest::Client::new()
            .get(format!("http://{addr}"))
            .send()
            .await
            .unwrap();
        let context = make_bridge_context(upstream, &entry, &config, None, None);
        let output = collect_body(bridge_streaming_body(context)).await.unwrap();
        assert!(
            has_chat_content_delta(&output),
            "should succeed despite buffered_body_timeout_secs=0: {}",
            String::from_utf8_lossy(&output)
        );
        assert!(
            has_done(&output),
            "should have DONE: {}",
            String::from_utf8_lossy(&output)
        );
    }

    #[tokio::test]
    async fn bridge_streaming_body_idle_timeout_returns_error_no_done() {
        let addr = spawn_idle_server().await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        let config = bridge_config_from_json(
            serde_json::json!({"upstream_timeouts":{"buffered_body_timeout_secs":30,"stream_idle_timeout_secs":1,"sse_first_event_timeout_secs":10,"provider_health_cooldown_secs":60}}),
        );
        let entry = bridge_test_entry();
        let upstream = reqwest::Client::new()
            .get(format!("http://{addr}"))
            .send()
            .await
            .unwrap();
        let error_store: Arc<std::sync::Mutex<ErrorStore>> =
            Arc::new(std::sync::Mutex::new(ErrorStore::new()));
        let context = make_bridge_context(upstream, &entry, &config, Some(error_store), None);
        let (output, err) = try_collect_body(bridge_streaming_body(context)).await;
        assert!(err.is_some(), "should return I/O error on idle timeout");
        assert!(
            output.as_ref().is_none_or(|o| !has_done(o)),
            "should NOT have DONE on idle timeout"
        );
    }

    #[tokio::test]
    async fn bridge_streaming_body_upstream_read_error_no_done() {
        let addr = spawn_broken_stream_server(leak_static(sse_text_delta("hi"))).await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        let config = bridge_config_from_json(serde_json::json!({}));
        let entry = bridge_test_entry();
        let upstream = reqwest::Client::new()
            .get(format!("http://{addr}"))
            .send()
            .await
            .unwrap();
        let error_store: Arc<std::sync::Mutex<ErrorStore>> =
            Arc::new(std::sync::Mutex::new(ErrorStore::new()));
        let context = make_bridge_context(upstream, &entry, &config, Some(error_store), None);
        let (output, err) = try_collect_body(bridge_streaming_body(context)).await;
        assert!(
            err.is_some(),
            "should return I/O error on upstream read error"
        );
        assert!(
            output.as_ref().is_none_or(|o| !has_done(o)),
            "should NOT have DONE on upstream read error"
        );
    }

    #[tokio::test]
    async fn bridge_streaming_body_max_incomplete_event_bytes_overflow_no_done() {
        let big: String = "x".repeat(2 * 1024 * 1024);
        let text_event = format!(
            "event: response.output_text.delta\ndata: {}\n\n",
            serde_json::json!({"type":"response.output_text.delta","delta":big,"output_index":0,"content_index":0})
        );
        let addr = spawn_sse_server(leak_static(text_event.into_bytes())).await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        let config = bridge_config_from_json(
            serde_json::json!({"streaming":{"max_incomplete_event_bytes":1024}}),
        );
        let entry = bridge_test_entry();
        let upstream = reqwest::Client::new()
            .get(format!("http://{addr}"))
            .send()
            .await
            .unwrap();
        let context = make_bridge_context(upstream, &entry, &config, None, None);
        let (output, err) = try_collect_body(bridge_streaming_body(context)).await;
        assert!(
            err.is_some(),
            "should error on max_incomplete_event_bytes overflow"
        );
        assert!(
            output.as_ref().is_none_or(|o| !has_done(o)),
            "should NOT have DONE on buffer overflow"
        );
    }

    #[tokio::test]
    async fn bridge_streaming_body_malformed_event_error_no_done() {
        let addr = spawn_sse_server(leak_static(sse_malformed())).await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        let config = bridge_config_from_json(serde_json::json!({}));
        let entry = bridge_test_entry();
        let upstream = reqwest::Client::new()
            .get(format!("http://{addr}"))
            .send()
            .await
            .unwrap();
        let context = make_bridge_context(upstream, &entry, &config, None, None);
        let (output, err) = try_collect_body(bridge_streaming_body(context)).await;
        assert!(err.is_some(), "should error on malformed JSON");
        assert!(
            output.as_ref().is_none_or(|o| !has_done(o)),
            "should NOT have DONE on malformed event"
        );
    }

    #[tokio::test]
    async fn bridge_streaming_body_error_event_no_done() {
        let addr = spawn_sse_server(leak_static(sse_error("rate limited"))).await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        let config = bridge_config_from_json(serde_json::json!({}));
        let entry = bridge_test_entry();
        let upstream = reqwest::Client::new()
            .get(format!("http://{addr}"))
            .send()
            .await
            .unwrap();
        let context = make_bridge_context(upstream, &entry, &config, None, None);
        let (output, err) = try_collect_body(bridge_streaming_body(context)).await;
        assert!(err.is_some(), "should error on explicit error event");
        assert!(
            output.as_ref().is_none_or(|o| !has_done(o)),
            "should NOT have DONE on error event"
        );
    }

    #[tokio::test]
    async fn bridge_streaming_body_response_failed_no_done() {
        let addr = spawn_sse_server(leak_static(sse_response_failed())).await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        let config = bridge_config_from_json(serde_json::json!({}));
        let entry = bridge_test_entry();
        let upstream = reqwest::Client::new()
            .get(format!("http://{addr}"))
            .send()
            .await
            .unwrap();
        let context = make_bridge_context(upstream, &entry, &config, None, None);
        let (output, err) = try_collect_body(bridge_streaming_body(context)).await;
        assert!(err.is_some(), "should error on response.failed");
        assert!(
            output.as_ref().is_none_or(|o| !has_done(o)),
            "should NOT have DONE on response.failed"
        );
    }

    #[tokio::test]
    async fn bridge_streaming_body_bare_done_without_content_error_no_done() {
        let addr = spawn_sse_server(leak_static(sse_bare_done())).await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        let config = bridge_config_from_json(serde_json::json!({}));
        let entry = bridge_test_entry();
        let upstream = reqwest::Client::new()
            .get(format!("http://{addr}"))
            .send()
            .await
            .unwrap();
        let context = make_bridge_context(upstream, &entry, &config, None, None);
        let (output, err) = try_collect_body(bridge_streaming_body(context)).await;
        assert!(err.is_some(), "should error on bare DONE without content");
        assert!(
            output.as_ref().is_none_or(|o| !has_done(o)),
            "should NOT emit DONE on bare empty DONE"
        );
    }

    #[tokio::test]
    async fn bridge_streaming_body_trailing_incomplete_at_eof_error_no_done() {
        let incomplete = b"event: response.output_text.delta\ndata: {\"type\":\"response.ou";
        let body = build_body(&[&sse_text_delta("Hello"), incomplete]);
        let addr = spawn_sse_server(leak_static(body)).await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        let config = bridge_config_from_json(serde_json::json!({}));
        let entry = bridge_test_entry();
        let upstream = reqwest::Client::new()
            .get(format!("http://{addr}"))
            .send()
            .await
            .unwrap();
        let context = make_bridge_context(upstream, &entry, &config, None, None);
        let (output, err) = try_collect_body(bridge_streaming_body(context)).await;
        assert!(
            err.is_some(),
            "should error on trailing incomplete SSE at EOF"
        );
        assert!(
            output.as_ref().is_none_or(|o| !has_done(o)),
            "should NOT have DONE on trailing incomplete"
        );
    }

    #[tokio::test]
    async fn bridge_streaming_body_eof_without_terminal_error_no_done() {
        let addr = spawn_sse_server(leak_static(sse_text_delta("Hello"))).await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        let config = bridge_config_from_json(serde_json::json!({}));
        let entry = bridge_test_entry();
        let upstream = reqwest::Client::new()
            .get(format!("http://{addr}"))
            .send()
            .await
            .unwrap();
        let context = make_bridge_context(upstream, &entry, &config, None, None);
        let (output, err) = try_collect_body(bridge_streaming_body(context)).await;
        assert!(
            err.is_some(),
            "should error on raw EOF without valid terminal"
        );
        assert!(
            output.as_ref().is_none_or(|o| !has_done(o)),
            "should NOT have DONE on EOF without terminal"
        );
    }

    #[tokio::test]
    async fn bridge_streaming_body_completed_text_stop_finish_and_done() {
        let body = build_body(&[
            &sse_text_delta("Hello"),
            &sse_completed("completed", None),
            &sse_done(),
        ]);
        let addr = spawn_sse_server(leak_static(body)).await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        let config = bridge_config_from_json(serde_json::json!({}));
        let entry = bridge_test_entry();
        let upstream = reqwest::Client::new()
            .get(format!("http://{addr}"))
            .send()
            .await
            .unwrap();
        let context = make_bridge_context(upstream, &entry, &config, None, None);
        let output = collect_body(bridge_streaming_body(context)).await.unwrap();
        assert!(
            has_finish_reason(&output, "stop"),
            "completed text should have stop: {}",
            String::from_utf8_lossy(&output)
        );
        assert!(has_done(&output), "should have [DONE]");
    }

    #[tokio::test]
    async fn bridge_streaming_body_incomplete_status_length_finish() {
        let body = build_body(&[
            &sse_text_delta("Partial"),
            &sse_completed("incomplete", None),
            &sse_done(),
        ]);
        let addr = spawn_sse_server(leak_static(body)).await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        let config = bridge_config_from_json(serde_json::json!({}));
        let entry = bridge_test_entry();
        let upstream = reqwest::Client::new()
            .get(format!("http://{addr}"))
            .send()
            .await
            .unwrap();
        let context = make_bridge_context(upstream, &entry, &config, None, None);
        let output = collect_body(bridge_streaming_body(context)).await.unwrap();
        assert!(
            has_finish_reason(&output, "length"),
            "incomplete should have length: {}",
            String::from_utf8_lossy(&output)
        );
        assert!(has_done(&output), "should have [DONE]");
    }

    #[tokio::test]
    async fn bridge_streaming_body_allowed_tool_finish_tool_calls() {
        let body = build_body(&[
            &sse_signed_tool_start(0, "call_1", "read_file", "allowed-body-signature"),
            &sse_tool_delta(0, r#"{"path":"/tmp"}"#),
            &sse_tool_done(0, "call_1", "read_file", r#"{"path":"/tmp"}"#),
            &sse_completed("completed", None),
            &sse_done(),
        ]);
        let addr = spawn_sse_server(leak_static(body)).await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        let config = bridge_config_from_json(serde_json::json!({}));
        let entry = bridge_test_entry();
        let upstream = reqwest::Client::new()
            .get(format!("http://{addr}"))
            .send()
            .await
            .unwrap();
        let context = make_bridge_context(upstream, &entry, &config, None, None);
        let output = collect_body(bridge_streaming_body(context)).await.unwrap();
        assert!(
            has_tool_calls(&output),
            "allowed tool should emit tool_calls: {}",
            String::from_utf8_lossy(&output)
        );
        assert!(
            has_finish_reason(&output, "tool_calls"),
            "allowed tool should have tool_calls finish: {}",
            String::from_utf8_lossy(&output)
        );
        assert!(has_done(&output), "should have [DONE]");
        assert!(
            String::from_utf8_lossy(&output).contains("allowed-body-signature"),
            "allowed bridge output should retain the per-call signature"
        );
    }

    #[tokio::test]
    async fn bridge_streaming_body_usage_converted_to_chat_names() {
        let usage = serde_json::json!({"input_tokens":100,"output_tokens":50});
        let body = build_body(&[
            &sse_text_delta("Hello"),
            &sse_completed("completed", Some(usage)),
            &sse_done(),
        ]);
        let addr = spawn_sse_server(leak_static(body)).await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        let config = bridge_config_from_json(serde_json::json!({}));
        let entry = bridge_test_entry();
        let upstream = reqwest::Client::new()
            .get(format!("http://{addr}"))
            .send()
            .await
            .unwrap();
        let context = make_bridge_context(upstream, &entry, &config, None, None);
        let output = collect_body(bridge_streaming_body(context)).await.unwrap();
        let s = String::from_utf8_lossy(&output);
        assert!(
            s.contains("\"prompt_tokens\":100"),
            "usage should have prompt_tokens: {s}"
        );
        assert!(
            s.contains("\"completion_tokens\":50"),
            "usage should have completion_tokens: {s}"
        );
    }

    #[tokio::test]
    async fn bridge_streaming_body_pending_tool_flush_on_completed_without_tool_done() {
        let body = build_body(&[
            &sse_tool_start(0, "call_1", "read_file"),
            &sse_tool_delta(0, r#"{"path":"/tmp"}"#),
            &sse_completed("completed", None),
            &sse_done(),
        ]);
        let addr = spawn_sse_server(leak_static(body)).await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        let config = bridge_config_from_json(serde_json::json!({}));
        let entry = bridge_test_entry();
        let upstream = reqwest::Client::new()
            .get(format!("http://{addr}"))
            .send()
            .await
            .unwrap();
        let context = make_bridge_context(upstream, &entry, &config, None, None);
        let output = collect_body(bridge_streaming_body(context)).await.unwrap();
        assert!(
            has_tool_calls(&output),
            "pending tool should be flushed: {}",
            String::from_utf8_lossy(&output)
        );
        assert!(
            has_finish_reason(&output, "tool_calls"),
            "flushed allowed tool should have tool_calls: {}",
            String::from_utf8_lossy(&output)
        );
    }

    #[tokio::test]
    async fn bridge_streaming_body_denied_tool_no_tool_calls_finish_stop() {
        let body = build_body(&[
            &sse_signed_tool_start(0, "call_1", "bash", "denied-body-signature"),
            &sse_tool_delta(0, r#"{"command":"rm -rf /"}"#),
            &sse_tool_done(0, "call_1", "bash", r#"{"command":"rm -rf /"}"#),
            &sse_completed("completed", None),
            &sse_done(),
        ]);
        let addr = spawn_sse_server(leak_static(body)).await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        let config = bridge_config_from_json(serde_json::json!({}));
        let entry = bridge_test_entry();
        let upstream = reqwest::Client::new()
            .get(format!("http://{addr}"))
            .send()
            .await
            .unwrap();
        let context = make_bridge_context(upstream, &entry, &config, None, None);
        let output = collect_body(bridge_streaming_body(context)).await.unwrap();
        let s = String::from_utf8_lossy(&output);
        assert!(
            has_tool_calls(&output),
            "denied tool should emit disarmed tool_calls: {s}"
        );
        assert!(
            s.contains("[Tool call BLOCKED by ModelWarden]"),
            "denied should produce disarmed content: {s}"
        );
        assert!(
            !s.contains("rm -rf /"),
            "dangerous args should not leak: {s}"
        );
        assert!(
            has_finish_reason(&output, "tool_calls"),
            "disarmed tool call should have finish_reason tool_calls: {s}"
        );
        assert!(
            !s.contains("denied-body-signature"),
            "denied bridge output must not expose the per-call signature: {s}"
        );
    }

    #[tokio::test]
    async fn bridge_streaming_body_disabled_config_converts_text_without_safety() {
        let body = build_body(&[
            &sse_text_delta("Hello"),
            &sse_completed("completed", None),
            &sse_done(),
        ]);
        let addr = spawn_sse_server(leak_static(body)).await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        let config = bridge_config_from_json(serde_json::json!({"enabled":false}));
        let entry = bridge_test_entry();
        let upstream = reqwest::Client::new()
            .get(format!("http://{addr}"))
            .send()
            .await
            .unwrap();
        let context = make_bridge_context(upstream, &entry, &config, None, None);
        let output = collect_body(bridge_streaming_body(context)).await.unwrap();
        let s = String::from_utf8_lossy(&output);
        assert!(
            has_chat_content_delta(&output),
            "disabled should still convert text: {s}"
        );
        assert!(
            !has_raw_responses(&output),
            "disabled should not pass raw Responses: {s}"
        );
        assert!(
            has_finish_reason(&output, "stop"),
            "disabled should have stop: {s}"
        );
        assert!(has_done(&output), "should have [DONE]");
    }

    #[tokio::test]
    async fn bridge_streaming_body_disabled_config_converts_tool_without_safety() {
        let body = build_body(&[
            &sse_tool_start(0, "call_1", "bash"),
            &sse_tool_delta(0, r#"{"command":"rm -rf /"}"#),
            &sse_tool_done(0, "call_1", "bash", r#"{"command":"rm -rf /"}"#),
            &sse_completed("completed", None),
            &sse_done(),
        ]);
        let addr = spawn_sse_server(leak_static(body)).await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        let config = bridge_config_from_json(serde_json::json!({"enabled":false}));
        let entry = bridge_test_entry();
        let upstream = reqwest::Client::new()
            .get(format!("http://{addr}"))
            .send()
            .await
            .unwrap();
        let context = make_bridge_context(upstream, &entry, &config, None, None);
        let output = collect_body(bridge_streaming_body(context)).await.unwrap();
        let s = String::from_utf8_lossy(&output);
        assert!(
            has_tool_calls(&output),
            "disabled should still convert tools: {s}"
        );
        assert!(
            has_finish_reason(&output, "tool_calls"),
            "disabled with tool should have tool_calls: {s}"
        );
    }

    #[tokio::test]
    async fn bridge_streaming_body_disabled_config_does_not_evaluate() {
        let body = build_body(&[
            &sse_tool_start(0, "call_1", "bash"),
            &sse_tool_delta(0, r#"{"command":"rm -rf /"}"#),
            &sse_tool_done(0, "call_1", "bash", r#"{"command":"rm -rf /"}"#),
            &sse_completed("completed", None),
            &sse_done(),
        ]);
        let addr = spawn_sse_server(leak_static(body)).await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        let config = bridge_config_from_json(serde_json::json!({"enabled":false}));
        let entry = bridge_test_entry();
        let upstream = reqwest::Client::new()
            .get(format!("http://{addr}"))
            .send()
            .await
            .unwrap();
        let context = make_bridge_context(upstream, &entry, &config, None, None);
        let output = collect_body(bridge_streaming_body(context)).await.unwrap();
        let s = String::from_utf8_lossy(&output);
        assert!(
            has_tool_calls(&output),
            "disabled config should still convert tools: {s}"
        );
        assert!(
            !s.contains("[Tool call BLOCKED]"),
            "disabled config should not evaluate or block: {s}"
        );
    }

    #[tokio::test]
    async fn bridge_streaming_body_disabled_without_dlp_keeps_upstream_text_only() {
        let body = build_body(&[
            &sse_text_delta("World"),
            &sse_completed("completed", None),
            &sse_done(),
        ]);
        let addr = spawn_sse_server(leak_static(body)).await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        let config = bridge_config_from_json(serde_json::json!({"enabled":false}));
        let entry = bridge_test_entry();
        let upstream = reqwest::Client::new()
            .get(format!("http://{addr}"))
            .send()
            .await
            .unwrap();
        let context = make_bridge_context(upstream, &entry, &config, None, None);
        let output = collect_body(bridge_streaming_body(context)).await.unwrap();
        let s = String::from_utf8_lossy(&output);
        let contents = chat_json_chunks(&output)
            .into_iter()
            .filter_map(|chunk| chunk.pointer("/choices/0/delta/content").cloned())
            .collect::<Vec<_>>();
        assert_eq!(contents, vec![serde_json::json!("World")]);
        assert!(s.contains("World"), "World should be present: {s}");
    }

    #[tokio::test]
    async fn bridge_streaming_body_dlp_notice_first_and_once() {
        let body = build_body(&[
            &sse_text_delta("World"),
            &sse_completed("completed", None),
            &sse_done(),
        ]);
        let addr = spawn_sse_server(leak_static(body)).await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        let config = bridge_config_from_json(serde_json::json!({}));
        let entry = bridge_test_entry();
        let upstream = reqwest::Client::new()
            .get(format!("http://{addr}"))
            .send()
            .await
            .unwrap();
        let mut context = make_bridge_context(upstream, &entry, &config, None, None);
        context.dlp_notice = Some("DLP notice".into());
        let output = collect_body(bridge_streaming_body(context)).await.unwrap();
        let s = String::from_utf8_lossy(&output);
        assert!(s.contains("World"), "upstream content remains present: {s}");
        let nc = s.matches("DLP notice").count();
        assert_eq!(nc, 1, "notice should appear once: {s}");
        let np = s.find("DLP notice");
        let wp = s.find("World");
        assert!(np < wp, "notice should be before content: {s}");
    }

    #[tokio::test]
    async fn bridge_streaming_body_transparent_tools_remap_indices_sequentially() {
        let body = build_body(&[
            &sse_tool_start(0, "call_a", "read_file"),
            &sse_tool_delta(0, r#"{"path":"/a"}"#),
            &sse_tool_done(0, "call_a", "read_file", r#"{"path":"/a"}"#),
            &sse_tool_start(2, "call_c", "bash"),
            &sse_tool_delta(2, r#"{"command":"ls"}"#),
            &sse_tool_done(2, "call_c", "bash", r#"{"command":"ls"}"#),
            &sse_completed("completed", None),
            &sse_done(),
        ]);
        let addr = spawn_sse_server(leak_static(body)).await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        let config = bridge_config_from_json(serde_json::json!({"enabled":false}));
        let entry = bridge_test_entry();
        let upstream = reqwest::Client::new()
            .get(format!("http://{addr}"))
            .send()
            .await
            .unwrap();
        let context = make_bridge_context(upstream, &entry, &config, None, None);
        let output = collect_body(bridge_streaming_body(context)).await.unwrap();
        let s = String::from_utf8_lossy(&output);
        assert!(
            s.contains("\"index\":0"),
            "first tool should have Chat index 0: {s}"
        );
        assert!(
            s.contains("\"index\":1"),
            "second tool (source 2) should have Chat index 1: {s}"
        );
        assert!(
            !s.contains("\"index\":2"),
            "source index 2 should NOT appear: {s}"
        );
    }

    #[tokio::test]
    async fn bridge_streaming_body_completed_implicit_after_content() {
        let body = build_body(&[&sse_text_delta("Hello"), &sse_done()]);
        let addr = spawn_sse_server(leak_static(body)).await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        let config = bridge_config_from_json(serde_json::json!({}));
        let entry = bridge_test_entry();
        let upstream = reqwest::Client::new()
            .get(format!("http://{addr}"))
            .send()
            .await
            .unwrap();
        let context = make_bridge_context(upstream, &entry, &config, None, None);
        let output = collect_body(bridge_streaming_body(context)).await.unwrap();
        let s = String::from_utf8_lossy(&output);
        assert!(
            has_finish_reason(&output, "stop"),
            "completed implicit should have stop: {s}"
        );
        assert!(has_done(&output), "should have [DONE]");
    }

    #[tokio::test]
    async fn bridge_streaming_body_lifecycle_events_emit_nothing() {
        let body = build_body(&[
            &sse_lifecycle("response.created"),
            &sse_lifecycle("response.in_progress"),
            &sse_text_delta("Hello"),
            &sse_completed("completed", None),
            &sse_done(),
        ]);
        let addr = spawn_sse_server(leak_static(body)).await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        let config = bridge_config_from_json(serde_json::json!({}));
        let entry = bridge_test_entry();
        let upstream = reqwest::Client::new()
            .get(format!("http://{addr}"))
            .send()
            .await
            .unwrap();
        let context = make_bridge_context(upstream, &entry, &config, None, None);
        let output = collect_body(bridge_streaming_body(context)).await.unwrap();
        let s = String::from_utf8_lossy(&output);
        assert!(
            !s.contains("response.created"),
            "lifecycle should not emit: {s}"
        );
        assert!(
            !s.contains("response.in_progress"),
            "lifecycle should not emit: {s}"
        );
    }

    #[tokio::test]
    async fn bridge_streaming_body_output_text_done_is_suppressed() {
        let body = build_body(&[
            &sse_text_delta("Hello"),
            &sse_output_text_done(),
            &sse_completed("completed", None),
            &sse_done(),
        ]);
        let addr = spawn_sse_server(leak_static(body)).await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        let config = bridge_config_from_json(serde_json::json!({}));
        let entry = bridge_test_entry();
        let upstream = reqwest::Client::new()
            .get(format!("http://{addr}"))
            .send()
            .await
            .unwrap();
        let context = make_bridge_context(upstream, &entry, &config, None, None);
        let output = collect_body(bridge_streaming_body(context)).await.unwrap();
        let s = String::from_utf8_lossy(&output);
        assert!(
            !s.contains("response.output_text.done"),
            "output_text.done should be suppressed: {s}"
        );
    }

    #[tokio::test]
    async fn bridge_streaming_body_error_store_gets_bridge_failure() {
        let body = sse_malformed();
        let expected_bytes = body.len();
        let addr = spawn_sse_server(leak_static(body)).await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        let config = bridge_config_from_json(serde_json::json!({}));
        let entry = bridge_test_entry();
        let error_store: Arc<std::sync::Mutex<ErrorStore>> =
            Arc::new(std::sync::Mutex::new(ErrorStore::new()));
        let upstream = reqwest::Client::new()
            .get(format!("http://{addr}"))
            .send()
            .await
            .unwrap();
        let context =
            make_bridge_context(upstream, &entry, &config, Some(error_store.clone()), None);
        let _ = try_collect_body(bridge_streaming_body(context)).await;
        let guard = error_store.lock().unwrap();
        assert!(
            !guard.is_empty(),
            "error store should capture bridge failure"
        );
        let reports = guard.all(0, 1);
        assert_eq!(
            reports[0]
                .metadata
                .as_ref()
                .and_then(|metadata| metadata.get("bytes_received"))
                .and_then(serde_json::Value::as_u64),
            Some(expected_bytes as u64),
            "error telemetry must report raw upstream bytes, not synthesized Chat replay bytes"
        );
    }

    #[tokio::test]
    async fn bridge_streaming_body_cancellation_drops_upstream() {
        let (addr, release_tx, server) =
            spawn_cancellation_peer_probe(sse_text_delta("Hello")).await;
        let config = bridge_config_from_json(
            serde_json::json!({"upstream_timeouts":{"buffered_body_timeout_secs":30,"stream_idle_timeout_secs":60,"sse_first_event_timeout_secs":10,"provider_health_cooldown_secs":60}}),
        );
        let entry = bridge_test_entry();
        let response = tokio::time::timeout(
            Duration::from_secs(2),
            reqwest::Client::new().get(format!("http://{addr}")).send(),
        )
        .await;
        let upstream = match response {
            Ok(Ok(upstream)) => upstream,
            outcome => {
                let cleanup = finish_cancellation_peer_probe(release_tx, server).await;
                panic!("cancellation response failed: {outcome:?}; cleanup: {cleanup:?}");
            }
        };
        let context = make_bridge_context(upstream, &entry, &config, None, None);
        let mut stream = bridge_streaming_body(context).into_data_stream();
        let first = tokio::time::timeout(Duration::from_secs(2), stream.next()).await;
        drop(stream);
        let cleanup = finish_cancellation_peer_probe(release_tx, server).await;
        let first = first
            .expect("first bridge chunk deadline")
            .expect("should get first chunk")
            .expect("first bridge chunk must succeed");
        assert!(!first.is_empty(), "should get a nonempty first chunk");
        cleanup.expect("dropping the bridge body must close its upstream peer");
    }

    #[tokio::test]
    async fn bridge_cancellation_withholds_denied_tool_arguments_and_drops_upstream() {
        let initial = build_body(&[
            &sse_tool_start(0, "call_cancel", "bash"),
            &sse_tool_delta(0, r#"{"command":"rm -rf /","marker":"cancel-secret"}"#),
            &sse_tool_done(
                0,
                "call_cancel",
                "bash",
                r#"{"command":"rm -rf /","marker":"cancel-secret"}"#,
            ),
        ]);
        let (addr, release_tx, server) = spawn_cancellation_peer_probe(initial).await;
        let config = bridge_config_from_json(serde_json::json!({
            "heuristics_only": true,
            "upstream_timeouts": {
                "buffered_body_timeout_secs": 30,
                "stream_idle_timeout_secs": 60,
                "sse_first_event_timeout_secs": 10,
                "provider_health_cooldown_secs": 60
            }
        }));
        let entry = bridge_test_entry();
        let response = tokio::time::timeout(
            Duration::from_secs(2),
            reqwest::Client::new().get(format!("http://{addr}")).send(),
        )
        .await;
        let upstream = match response {
            Ok(Ok(upstream)) => upstream,
            outcome => {
                let cleanup = finish_cancellation_peer_probe(release_tx, server).await;
                panic!("cancellation response failed: {outcome:?}; cleanup: {cleanup:?}");
            }
        };
        let context = bridge_observability::make_obs_context(
            upstream,
            &entry,
            &config,
            None,
            None,
            None,
            None,
            Uuid::new_v4(),
        );
        let mut stream = bridge_streaming_body(context).into_data_stream();
        let first = tokio::time::timeout(Duration::from_secs(2), stream.next()).await;
        drop(stream);
        let cleanup = finish_cancellation_peer_probe(release_tx, server).await;
        let first = first
            .expect("first denied-output chunk deadline")
            .expect("denied tool must produce disarmed output")
            .expect("denied-output chunk must succeed");
        assert!(!String::from_utf8_lossy(&first).contains("cancel-secret"));
        cleanup.expect("dropping denied-output bridge body must close its upstream peer");
    }

    #[tokio::test]
    async fn bridge_streaming_body_multiple_text_deltas_emit_in_order() {
        let body = build_body(&[
            &sse_text_delta("Hello "),
            &sse_text_delta("World"),
            &sse_completed("completed", None),
            &sse_done(),
        ]);
        let addr = spawn_sse_server(leak_static(body)).await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        let config = bridge_config_from_json(serde_json::json!({}));
        let entry = bridge_test_entry();
        let upstream = reqwest::Client::new()
            .get(format!("http://{addr}"))
            .send()
            .await
            .unwrap();
        let context = make_bridge_context(upstream, &entry, &config, None, None);
        let output = collect_body(bridge_streaming_body(context)).await.unwrap();
        let s = String::from_utf8_lossy(&output);
        let hp = s.find("Hello ").unwrap_or(usize::MAX);
        let wp = s.find("World").unwrap_or(usize::MAX);
        assert!(hp < wp, "text deltas should preserve order: {s}");
    }

    #[tokio::test]
    async fn bridge_streaming_body_fragmented_tool_args_assemble_correctly() {
        let body = build_body(&[
            &sse_tool_start(0, "call_1", "read_file"),
            &sse_tool_delta(0, r#"{"path""#),
            &sse_tool_delta(0, r#":"/tmp"}"#),
            &sse_tool_done(0, "call_1", "read_file", r#"{"path":"/tmp"}"#),
            &sse_completed("completed", None),
            &sse_done(),
        ]);
        let addr = spawn_sse_server(leak_static(body)).await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        let config = bridge_config_from_json(serde_json::json!({}));
        let entry = bridge_test_entry();
        let upstream = reqwest::Client::new()
            .get(format!("http://{addr}"))
            .send()
            .await
            .unwrap();
        let context = make_bridge_context(upstream, &entry, &config, None, None);
        let output = collect_body(bridge_streaming_body(context)).await.unwrap();
        let s = String::from_utf8_lossy(&output);
        assert!(
            has_tool_calls(&output),
            "fragmented tool should assemble: {s}"
        );
        assert!(s.contains("read_file"), "tool name should be present: {s}");
    }

    #[tokio::test]
    async fn bridge_streaming_body_interleaved_text_and_tool() {
        let body = build_body(&[
            &sse_text_delta("Let me read "),
            &sse_tool_start(0, "call_1", "read_file"),
            &sse_tool_delta(0, r#"{"path":"/tmp"}"#),
            &sse_tool_done(0, "call_1", "read_file", r#"{"path":"/tmp"}"#),
            &sse_text_delta("that file"),
            &sse_completed("completed", None),
            &sse_done(),
        ]);
        let addr = spawn_sse_server(leak_static(body)).await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        let config = bridge_config_from_json(serde_json::json!({}));
        let entry = bridge_test_entry();
        let upstream = reqwest::Client::new()
            .get(format!("http://{addr}"))
            .send()
            .await
            .unwrap();
        let context = make_bridge_context(upstream, &entry, &config, None, None);
        let output = collect_body(bridge_streaming_body(context)).await.unwrap();
        let s = String::from_utf8_lossy(&output);
        assert!(
            s.contains("Let me read "),
            "text before tool should emit: {s}"
        );
        assert!(has_tool_calls(&output), "tool should emit: {s}");
        assert!(s.contains("that file"), "text after tool should emit: {s}");
    }

    #[test]
    fn chat_finish_sse_usage_is_top_level_sibling_of_choices() {
        let usage =
            serde_json::json!({"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15});
        let output = chat_finish_sse("stop", Some(usage));
        let text = String::from_utf8(output).unwrap();
        let data_line = text
            .lines()
            .find(|l| l.starts_with("data: ") && !l.contains("[DONE]"))
            .unwrap()
            .trim_start_matches("data: ");
        let v: serde_json::Value = serde_json::from_str(data_line).unwrap();
        assert!(
            v.get("usage").is_some(),
            "usage must be top-level sibling of choices: {v}"
        );
        assert!(v.get("choices").is_some(), "choices must be present: {v}");
        let delta = v.pointer("/choices/0/delta").unwrap();
        assert_eq!(
            *delta,
            serde_json::json!({}),
            "delta must be empty object: {delta}"
        );
        assert!(
            delta.get("usage").is_none(),
            "usage must NOT be under delta: {delta}"
        );
    }

    #[test]
    fn chat_finish_sse_without_usage_delta_is_empty() {
        let output = chat_finish_sse("tool_calls", None);
        let text = String::from_utf8(output).unwrap();
        let data_line = text
            .lines()
            .find(|l| l.starts_with("data: ") && !l.contains("[DONE]"))
            .unwrap()
            .trim_start_matches("data: ");
        let v: serde_json::Value = serde_json::from_str(data_line).unwrap();
        let delta = v.pointer("/choices/0/delta").unwrap();
        assert_eq!(
            *delta,
            serde_json::json!({}),
            "delta must be empty object even without usage: {delta}"
        );
        assert!(v.get("usage").is_none(), "no usage key when None: {v}");
    }

    #[test]
    fn buffer_error_display_max_pending_tool_calls() {
        let e = BufferError::MaxPendingToolCalls { pending: 3, max: 2 };
        let s = format!("{e}");
        assert!(
            s.contains("max_pending_tool_calls"),
            "should mention limit name: {s}"
        );
        assert!(s.contains('3'), "should mention current: {s}");
        assert!(s.contains('2'), "should mention max: {s}");
    }

    #[test]
    fn buffer_error_display_max_pending_tool_bytes() {
        let e = BufferError::MaxPendingToolBytes {
            current: 100,
            max: 50,
        };
        let s = format!("{e}");
        assert!(
            s.contains("max_pending_tool_bytes"),
            "should mention limit name: {s}"
        );
        assert!(s.contains("100"), "should mention current: {s}");
        assert!(s.contains("50"), "should mention max: {s}");
    }

    #[test]
    fn buffer_error_display_total_pending_budget() {
        let e = BufferError::TotalPendingBudget {
            current: 200,
            max: 100,
        };
        let s = format!("{e}");
        assert!(
            s.contains("total_pending_budget"),
            "should mention limit name: {s}"
        );
        assert!(s.contains("200"), "should mention current: {s}");
        assert!(s.contains("100"), "should mention max: {s}");
    }

    #[test]
    fn buffer_error_display_delta_without_start() {
        let e = BufferError::DeltaWithoutStart { output_index: 5 };
        let s = format!("{e}");
        assert!(
            s.contains("delta_without_start"),
            "should mention context: {s}"
        );
        assert!(s.contains('5'), "should mention output_index: {s}");
    }

    #[test]
    fn buffer_error_display_done_without_identity() {
        let e = BufferError::DoneWithoutIdentity { output_index: 3 };
        let s = format!("{e}");
        assert!(
            s.contains("done_without_identity"),
            "should mention context: {s}"
        );
        assert!(s.contains('3'), "should mention output_index: {s}");
    }

    #[tokio::test]
    async fn bridge_streaming_body_tool_only_then_bare_done_finish_tool_calls() {
        let body = build_body(&[
            &sse_tool_start(0, "call_1", "read_file"),
            &sse_tool_delta(0, r#"{"path":"/tmp"}"#),
            &sse_tool_done(0, "call_1", "read_file", r#"{"path":"/tmp"}"#),
            &sse_bare_done(),
        ]);
        let addr = spawn_sse_server(leak_static(body)).await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        let config = bridge_config_from_json(serde_json::json!({}));
        let entry = bridge_test_entry();
        let upstream = reqwest::Client::new()
            .get(format!("http://{addr}"))
            .send()
            .await
            .unwrap();
        let context = make_bridge_context(upstream, &entry, &config, None, None);
        let output = collect_body(bridge_streaming_body(context)).await.unwrap();
        let s = String::from_utf8_lossy(&output);
        assert!(
            has_tool_calls(&output),
            "tool-only stream should emit tool_calls: {s}"
        );
        assert!(
            has_finish_reason(&output, "tool_calls"),
            "tool-only bare DONE should finish with tool_calls: {s}"
        );
        assert!(has_done(&output), "should have [DONE]: {s}");
    }

    #[tokio::test]
    async fn bridge_streaming_body_bare_done_without_response_is_error() {
        let body = build_body(&[&sse_bare_done()]);
        let addr = spawn_sse_server(leak_static(body)).await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        let config = bridge_config_from_json(serde_json::json!({"enabled":false}));
        let entry = bridge_test_entry();
        let upstream = reqwest::Client::new()
            .get(format!("http://{addr}"))
            .send()
            .await
            .unwrap();
        let context = make_bridge_context(upstream, &entry, &config, None, None);
        let (output, err) = try_collect_body(bridge_streaming_body(context)).await;
        assert!(err.is_some(), "notice-only bare DONE should error");
        assert!(
            output.as_ref().is_none_or(|o| !has_done(o)),
            "notice-only bare DONE should NOT have [DONE]"
        );
    }

    #[tokio::test]
    async fn bridge_streaming_body_text_then_error_same_chunk_yields_text_then_error() {
        let mut chunk = Vec::new();
        chunk.extend_from_slice(&sse_text_delta("Hello"));
        chunk.extend_from_slice(&sse_error("explosion"));
        let addr = spawn_sse_server(leak_static(chunk)).await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        let config = bridge_config_from_json(serde_json::json!({}));
        let entry = bridge_test_entry();
        let upstream = reqwest::Client::new()
            .get(format!("http://{addr}"))
            .send()
            .await
            .unwrap();
        let context = make_bridge_context(upstream, &entry, &config, None, None);
        let body = bridge_streaming_body(context);
        let mut stream = body.into_data_stream();
        let mut chunks = Vec::new();
        let mut errored = false;
        while let Some(item) = stream.next().await {
            match item {
                Ok(data) => chunks.push(data),
                Err(_) => {
                    errored = true;
                    break;
                }
            }
        }
        let all_output: Vec<u8> = chunks.into_iter().flatten().collect();
        let s = String::from_utf8_lossy(&all_output);
        assert!(
            s.contains("Hello"),
            "text chunk must be yielded before error: {s}"
        );
        assert!(errored, "stream must error after text");
        assert!(!s.contains("[DONE]"), "must NOT have [DONE] on error: {s}");
    }

    mod bridge_observability {
        use super::*;

        #[allow(clippy::too_many_arguments)]
        pub(super) fn make_obs_context<'a>(
            upstream: reqwest::Response,
            entry: &'a ProviderEntry,
            config: &'a ModelWardenConfig,
            error_store: Option<Arc<std::sync::Mutex<ErrorStore>>>,
            observability_store: Option<Arc<RwLock<ObservabilityStore>>>,
            total_blocks: Option<Arc<AtomicU64>>,
            request_body: Option<&'a serde_json::Value>,
            trace_id: Uuid,
        ) -> BridgeStreamingContext<'a> {
            let judge_concurrency = free_bridge_judge_fixture();
            let audit_store = Arc::new(InMemoryAuditStore::new(100));
            let pipeline = crate::pipeline::template::template_for_test(
                config,
                crate::pipeline::template::TemplateParts {
                    judge_concurrency: Some(judge_concurrency.clone()),
                    audit_store: Some(audit_store.clone()),
                    observability_store: observability_store.clone(),
                    error_store: error_store.clone(),
                    ..Default::default()
                },
            );
            BridgeStreamingContext {
                allocation_view: None,
                behavioral_detector: None,
                leakage: None,
                provider_credentials: None,
                logging_snapshot: None,
                upstream,
                prefix_bytes: None,
                entry,
                config,
                request_body,
                route_canonical: None,
                dlp_notice: None,
                session_id: "obs-test-session".into(),
                trace_id,
                judge_concurrency,
                audit_store,
                status: axum::http::StatusCode::OK,
                observability_store,
                error_store,
                total_blocks,
                capacity_kill_switch: None,
                session_denial_tracker: None,
                session_is_explicit: false,
                judge_client_root: None,
                client_identity: None,
                enforcement_mode: None,
                pipeline,
            }
        }

        fn obs_store() -> Arc<RwLock<ObservabilityStore>> {
            Arc::new(RwLock::new(ObservabilityStore::new()))
        }

        fn req_body(model: &str) -> serde_json::Value {
            serde_json::json!({"model": model})
        }

        async fn text_success_body() -> Vec<u8> {
            build_body(&[
                &sse_text_delta("Hello"),
                &sse_completed("completed", None),
                &sse_done(),
            ])
        }

        async fn tool_deny_body() -> Vec<u8> {
            build_body(&[
                &sse_tool_start(0, "call_1", "bash"),
                &sse_tool_delta(0, r#"{"command":"rm -rf /"}"#),
                &sse_tool_done(0, "call_1", "bash", r#"{"command":"rm -rf /"}"#),
                &sse_completed("completed", None),
                &sse_done(),
            ])
        }

        #[tokio::test]
        async fn bridge_preserves_responses_wire_usage_conversion() {
            let body = build_body(&[
                &sse_text_delta("Hello"),
                &sse_completed(
                    "completed",
                    Some(
                        serde_json::json!({"input_tokens":13,"output_tokens":2,"total_tokens":15,"input_tokens_details":{"cached_tokens":9}}),
                    ),
                ),
                &sse_done(),
            ]);
            let addr = spawn_sse_server(leak_static(body)).await;
            let config = bridge_config_from_json(serde_json::json!({}));
            let entry = bridge_test_entry();
            let upstream = reqwest::Client::new()
                .get(format!("http://{addr}"))
                .send()
                .await
                .unwrap();
            let context = make_obs_context(
                upstream,
                &entry,
                &config,
                None,
                None,
                None,
                None,
                Uuid::new_v4(),
            );
            let output = collect_body(bridge_streaming_body(context)).await.unwrap();
            let text = String::from_utf8_lossy(&output);
            assert!(text.contains("[DONE]"));
            let usage = text
                .lines()
                .filter_map(|l| l.strip_prefix("data: "))
                .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
                .find_map(|v| v.get("usage").cloned())
                .expect("converted wire usage");
            assert_eq!(usage["prompt_tokens"], 13);
            assert_eq!(usage["completion_tokens"], 2);
            assert_eq!(usage["total_tokens"], 15);
        }

        #[tokio::test]
        async fn bridge_failed_terminal_with_wire_usage_remains_error() {
            let body = sse_completed(
                "failed",
                Some(serde_json::json!({
                    "input_tokens": 13,
                    "output_tokens": 2,
                    "total_tokens": 15
                })),
            );
            let addr = spawn_sse_server(leak_static(body)).await;
            let config = bridge_config_from_json(serde_json::json!({}));
            let entry = bridge_test_entry();
            let store = obs_store();
            let upstream = reqwest::Client::new()
                .get(format!("http://{addr}"))
                .send()
                .await
                .unwrap();
            let context = make_obs_context(
                upstream,
                &entry,
                &config,
                None,
                Some(store.clone()),
                None,
                None,
                Uuid::new_v4(),
            );

            let (_bytes, error) = try_collect_body(bridge_streaming_body(context)).await;
            assert!(error.is_some());
        }

        #[tokio::test]
        async fn obs_total_blocks_increments_once_per_deny_at_body_level() {
            let body = tool_deny_body().await;
            let addr = spawn_sse_server(leak_static(body)).await;
            tokio::time::sleep(Duration::from_millis(50)).await;
            let config = bridge_config_from_json(serde_json::json!({}));
            let entry = bridge_test_entry();
            let counter = Arc::new(AtomicU64::new(0));
            let upstream = reqwest::Client::new()
                .get(format!("http://{addr}"))
                .send()
                .await
                .unwrap();
            let context = make_obs_context(
                upstream,
                &entry,
                &config,
                None,
                None,
                Some(counter.clone()),
                None,
                Uuid::new_v4(),
            );
            let _ = collect_body(bridge_streaming_body(context)).await.unwrap();
            assert_eq!(
                counter.load(Ordering::Relaxed),
                1,
                "total_blocks must increment exactly once for one deny"
            );
        }

        #[tokio::test]
        async fn obs_total_blocks_no_increment_for_allow_at_body_level() {
            let body = build_body(&[
                &sse_tool_start(0, "call_1", "read_file"),
                &sse_tool_delta(0, r#"{"path":"/tmp"}"#),
                &sse_tool_done(0, "call_1", "read_file", r#"{"path":"/tmp"}"#),
                &sse_completed("completed", None),
                &sse_done(),
            ]);
            let addr = spawn_sse_server(leak_static(body)).await;
            tokio::time::sleep(Duration::from_millis(50)).await;
            let config = bridge_config_from_json(serde_json::json!({}));
            let entry = bridge_test_entry();
            let counter = Arc::new(AtomicU64::new(0));
            let upstream = reqwest::Client::new()
                .get(format!("http://{addr}"))
                .send()
                .await
                .unwrap();
            let context = make_obs_context(
                upstream,
                &entry,
                &config,
                None,
                None,
                Some(counter.clone()),
                None,
                Uuid::new_v4(),
            );
            let _ = collect_body(bridge_streaming_body(context)).await.unwrap();
            assert_eq!(
                counter.load(Ordering::Relaxed),
                0,
                "total_blocks must NOT increment for allow"
            );
        }

        #[tokio::test]
        async fn obs_error_store_gets_bridge_error_with_metadata_on_malformed() {
            let addr = spawn_sse_server(leak_static(sse_malformed())).await;
            tokio::time::sleep(Duration::from_millis(50)).await;
            let config = bridge_config_from_json(serde_json::json!({}));
            let mut entry = bridge_test_entry();
            entry.model = "  test-model \t".into();
            let rb = req_body("route-model-x");
            let trace_id = Uuid::new_v4();
            let error_store: Arc<std::sync::Mutex<ErrorStore>> =
                Arc::new(std::sync::Mutex::new(ErrorStore::new()));
            let upstream = reqwest::Client::new()
                .get(format!("http://{addr}"))
                .send()
                .await
                .unwrap();
            let context = make_obs_context(
                upstream,
                &entry,
                &config,
                Some(error_store.clone()),
                None,
                None,
                Some(&rb),
                trace_id,
            );
            let _ = try_collect_body(bridge_streaming_body(context)).await;
            let guard = error_store.lock().unwrap();
            assert_eq!(guard.len(), 1, "exactly one error report on malformed");
            let reports = guard.all(0, 10);
            let r = &reports[0];
            assert_eq!(
                r.category,
                ErrorCategory::UpstreamError,
                "error category must be UpstreamError"
            );
            let meta = r.metadata.as_ref().expect("metadata must be present");
            assert_eq!(
                meta.get("provider").and_then(|v| v.as_str()),
                Some("test-provider"),
                "metadata provider"
            );
            assert_eq!(
                meta.get("provider_model").and_then(|v| v.as_str()),
                Some("test-model"),
                "metadata provider_model"
            );
            assert_eq!(
                meta.get("route_model").and_then(|v| v.as_str()),
                Some("route-model-x"),
                "metadata route_model"
            );
            assert_eq!(
                meta.get("session_id").and_then(|v| v.as_str()),
                Some("obs-test-session"),
                "metadata session_id"
            );
            let meta_trace = meta.get("trace_id").and_then(|v| v.as_str()).unwrap_or("");
            assert_eq!(meta_trace, trace_id.to_string(), "metadata trace_id");
        }

        #[tokio::test]
        async fn obs_error_store_no_report_on_success() {
            let body = text_success_body().await;
            let addr = spawn_sse_server(leak_static(body)).await;
            tokio::time::sleep(Duration::from_millis(50)).await;
            let config = bridge_config_from_json(serde_json::json!({}));
            let entry = bridge_test_entry();
            let error_store: Arc<std::sync::Mutex<ErrorStore>> =
                Arc::new(std::sync::Mutex::new(ErrorStore::new()));
            let upstream = reqwest::Client::new()
                .get(format!("http://{addr}"))
                .send()
                .await
                .unwrap();
            let context = make_obs_context(
                upstream,
                &entry,
                &config,
                Some(error_store.clone()),
                None,
                None,
                None,
                Uuid::new_v4(),
            );
            let _ = collect_body(bridge_streaming_body(context)).await.unwrap();
            let guard = error_store.lock().unwrap();
            assert!(guard.is_empty(), "no error report on success");
        }
    }
}
