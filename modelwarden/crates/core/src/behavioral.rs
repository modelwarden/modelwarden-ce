//! Sliding-window retry-loop frequency, including calls with varied arguments.
//!
//! The (limit + 1)th same-tool/category attempt trips. Tripped attempts are not
//! inserted: further matching attempts trip until recorded entries age out.
//! Unknown categories count only toward the tool limit. Ordered attack patterns
//! belong to `tool_chains`; this module never matches a subsequence.
//!
//! Request policy snapshots have separate windows. Concurrent old/new requests
//! cannot reset each other's history by alternately applying different settings.
//! State is ephemeral; idle sessions and stale tool names are garbage-collected.

use crate::{config::BehavioralConfig, tool_chains::ToolCallCategory};
use std::{
    collections::{HashMap, VecDeque},
    time::{Duration, Instant},
};

const DEFAULT_SESSION_IDLE_SECS: u64 = 300;
const GC_INTERVAL_SECS: u64 = 30;
const MAX_TRACKED_BEHAVIORAL_SESSIONS: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BehavioralVerdict {
    ToolFrequency,
    CategoryFrequency,
}

impl std::fmt::Display for BehavioralVerdict {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::ToolFrequency => "tool_frequency",
            Self::CategoryFrequency => "category_frequency",
        })
    }
}

#[derive(Default)]
struct SessionState {
    tools: HashMap<String, VecDeque<Instant>>,
    categories: HashMap<ToolCallCategory, VecDeque<Instant>>,
    last_seen: Option<Instant>,
}

pub struct BehavioralDetector {
    config: BehavioralConfig,
    sessions: HashMap<(String, BehavioralConfig), SessionState>,
    session_idle_secs: u64,
    last_gc: Option<Instant>,
}

impl BehavioralDetector {
    pub fn new(
        max_tool_calls: u32,
        max_category_calls: u32,
        window_secs: u64,
        enabled: bool,
    ) -> Self {
        Self::from_config(&BehavioralConfig {
            enabled,
            max_tool_calls,
            max_category_calls,
            window_secs,
        })
    }

    pub fn from_config(config: &BehavioralConfig) -> Self {
        Self {
            config: config.clone(),
            sessions: HashMap::new(),
            session_idle_secs: DEFAULT_SESSION_IDLE_SECS,
            last_gc: None,
        }
    }

    pub fn check_or_record(
        &mut self,
        session_id: &str,
        tool_name: &str,
        category: ToolCallCategory,
    ) -> Option<BehavioralVerdict> {
        self.check_at(
            &self.config.clone(),
            session_id,
            tool_name,
            category,
            Instant::now(),
        )
    }

    /// Use the immutable policy snapshot belonging to this request. Caller must
    /// honor the outer loop-prevention enable flag before invoking the detector.
    pub fn check_with_config(
        &mut self,
        config: &BehavioralConfig,
        session_id: &str,
        tool_name: &str,
        category: ToolCallCategory,
    ) -> Option<BehavioralVerdict> {
        self.check_at(config, session_id, tool_name, category, Instant::now())
    }

    /// Categories representing non-credential read-only inspection (`FileRead`
    /// and `Reconnaissance`, never `CredentialAccess`).
    pub fn is_read_only_category(category: ToolCallCategory) -> bool {
        matches!(
            category,
            ToolCallCategory::FileRead | ToolCallCategory::Reconnaissance
        )
    }

    /// Policy-aware check (`BUG-019-15`): when `read_only_exempt` is true for
    /// a verified non-credential, non-flagged read-only inspection call, exempt
    /// it from the low behavioral burst cap without losing strict caps on
    /// mutating, execution, or credential bursts.
    pub fn check_with_policy(
        &mut self,
        config: &BehavioralConfig,
        session_id: &str,
        tool_name: &str,
        category: ToolCallCategory,
        read_only_exempt: bool,
    ) -> Option<BehavioralVerdict> {
        if read_only_exempt && Self::is_read_only_category(category) {
            return None;
        }
        self.check_at(config, session_id, tool_name, category, Instant::now())
    }

    fn gc_if_due(&mut self, now: Instant, incoming_key: &(String, BehavioralConfig)) {
        let should_gc = self.sessions.len() >= MAX_TRACKED_BEHAVIORAL_SESSIONS
            || self.last_gc.is_none_or(|last| {
                now.saturating_duration_since(last) >= Duration::from_secs(GC_INTERVAL_SECS)
            });
        if should_gc {
            self.last_gc = Some(now);
            let idle_base = self.session_idle_secs;
            self.sessions.retain(|(_, profile), state| {
                let idle = Duration::from_secs(idle_base.max(profile.window_secs));
                state
                    .last_seen
                    .is_some_and(|last| now.saturating_duration_since(last) < idle)
            });
        }
        if self.sessions.len() >= MAX_TRACKED_BEHAVIORAL_SESSIONS
            && !self.sessions.contains_key(incoming_key)
            && let Some(oldest) = self
                .sessions
                .iter()
                .min_by_key(|(_, state)| state.last_seen)
                .map(|(key, _)| key.clone())
        {
            self.sessions.remove(&oldest);
        }
    }

    fn check_at(
        &mut self,
        config: &BehavioralConfig,
        session_id: &str,
        tool_name: &str,
        category: ToolCallCategory,
        now: Instant,
    ) -> Option<BehavioralVerdict> {
        if !config.enabled {
            return None;
        }
        let key = (session_id.into(), config.clone());
        self.gc_if_due(now, &key);
        let idle = Duration::from_secs(self.session_idle_secs.max(config.window_secs));
        let state = self.sessions.entry(key).or_default();
        if state
            .last_seen
            .is_some_and(|last| now.saturating_duration_since(last) >= idle)
        {
            state.tools.clear();
            state.categories.clear();
        }
        state.last_seen = Some(now);
        let window = Duration::from_secs(config.window_secs);
        state.tools.retain(|_, times| trim(times, now, window));
        state.categories.retain(|_, times| trim(times, now, window));
        let tool_count = state.tools.get(tool_name).map_or(0, VecDeque::len);
        if tool_count >= config.max_tool_calls as usize {
            return Some(BehavioralVerdict::ToolFrequency);
        }
        if category != ToolCallCategory::Unknown
            && state.categories.get(&category).map_or(0, VecDeque::len)
                >= config.max_category_calls as usize
        {
            return Some(BehavioralVerdict::CategoryFrequency);
        }
        state
            .tools
            .entry(tool_name.into())
            .or_default()
            .push_back(now);
        if category != ToolCallCategory::Unknown {
            state.categories.entry(category).or_default().push_back(now);
        }
        None
    }

    pub fn reset(&mut self, session_id: &str) {
        self.sessions.retain(|(id, _), _| id != session_id);
    }
}

fn trim(times: &mut VecDeque<Instant>, now: Instant, window: Duration) -> bool {
    while times
        .front()
        .is_some_and(|time| now.saturating_duration_since(*time) >= window)
    {
        times.pop_front();
    }
    !times.is_empty()
}

#[cfg(test)]
mod tests;
