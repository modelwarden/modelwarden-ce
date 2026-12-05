use serde::{Deserialize, Serialize};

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
