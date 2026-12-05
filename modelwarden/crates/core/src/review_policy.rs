use crate::config::{JudgeReviewPolicy, ModelWardenConfig};
use crate::types::{HeuristicVerdict, ToolCall};

pub const DEFAULT_REVIEW_REASON: &str = "policy:all_tools_review";

pub fn apply_default_review_policy(
    _tool_call: &ToolCall,
    verdict: HeuristicVerdict,
    config: &ModelWardenConfig,
) -> HeuristicVerdict {
    if matches!(verdict, HeuristicVerdict::Allow) && should_judge_allowed_calls(config) {
        HeuristicVerdict::Flag(DEFAULT_REVIEW_REASON.into())
    } else {
        verdict
    }
}

pub fn should_judge_allowed_calls(config: &ModelWardenConfig) -> bool {
    matches!(config.judge.review_policy, JudgeReviewPolicy::AllTools)
        && !config.heuristics_only
        && config.judge.has_configured_providers()
}

pub(crate) fn wildcard_match_ci(pattern: &str, value: &str) -> bool {
    if !pattern.contains('*') {
        return pattern.eq_ignore_ascii_case(value);
    }

    let pattern = pattern.to_ascii_lowercase();
    let value = value.to_ascii_lowercase();
    let parts: Vec<&str> = pattern.split('*').collect();
    let mut remainder = value.as_str();

    if let Some(first) = parts.first()
        && !first.is_empty()
    {
        let Some(after_prefix) = remainder.strip_prefix(first) else {
            return false;
        };
        remainder = after_prefix;
    }

    for part in parts.iter().skip(1).take(parts.len().saturating_sub(2)) {
        if part.is_empty() {
            continue;
        }
        let Some(index) = remainder.find(part) else {
            return false;
        };
        remainder = &remainder[index + part.len()..];
    }

    if let Some(last) = parts.last()
        && !last.is_empty()
    {
        return remainder.ends_with(last);
    }
    true
}
