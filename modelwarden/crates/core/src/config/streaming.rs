use serde::{Deserialize, Serialize};

pub const MAX_INCOMPLETE_EVENT_BYTES_LIMIT: usize = 64 * 1024 * 1024;
pub const MAX_PENDING_TOOL_BYTES_LIMIT: usize = 128 * 1024 * 1024;
pub const MAX_PENDING_TOOL_CALLS_LIMIT: usize = 10_000;
pub const MAX_TOTAL_PENDING_BUDGET_LIMIT: usize = 512 * 1024 * 1024;
pub const MAX_SUPPRESSED_STREAM_EVENTS_LIMIT: usize = 10_000_000;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct StreamingConfig {
    pub max_incomplete_event_bytes: usize,
    pub max_pending_tool_bytes: usize,
    pub max_pending_tool_calls: usize,
    pub total_pending_budget: usize,
    pub max_suppressed_stream_events: usize,
}

impl Default for StreamingConfig {
    fn default() -> Self {
        Self {
            max_incomplete_event_bytes: 1024 * 1024,
            max_pending_tool_bytes: 4 * 1024 * 1024,
            max_pending_tool_calls: 128,
            total_pending_budget: 64 * 1024 * 1024,
            max_suppressed_stream_events: 262_144,
        }
    }
}
