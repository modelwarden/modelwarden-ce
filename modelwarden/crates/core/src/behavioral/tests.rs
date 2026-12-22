use super::*;
use ToolCallCategory::{FileRead, Unknown};

fn config(tool: u32, category: u32, window: u64) -> BehavioralConfig {
    BehavioralConfig {
        enabled: true,
        max_tool_calls: tool,
        max_category_calls: category,
        window_secs: window,
    }
}

#[test]
fn tool_limit_trips_after_n_and_does_not_extend_cooldown() {
    let cfg = config(3, 100, 30);
    let mut detector = BehavioralDetector::from_config(&cfg);
    let now = Instant::now();
    for _ in 0..3 {
        assert_eq!(detector.check_at(&cfg, "s", "read", FileRead, now), None);
    }
    assert_eq!(
        detector.check_at(&cfg, "s", "read", FileRead, now + Duration::from_secs(29)),
        Some(BehavioralVerdict::ToolFrequency)
    );
    assert_eq!(
        detector.sessions[&("s".into(), cfg.clone())].tools["read"].len(),
        3
    );
    assert_eq!(
        detector.check_at(&cfg, "s", "read", FileRead, now + Duration::from_secs(30)),
        None
    );
}

#[test]
fn category_counts_different_tools_and_tool_reason_wins_ties() {
    let cfg = config(10, 3, 30);
    let mut detector = BehavioralDetector::from_config(&cfg);
    for name in ["cat", "head", "tail"] {
        assert_eq!(detector.check_or_record("s", name, FileRead), None);
    }
    assert_eq!(
        detector.check_or_record("s", "grep", FileRead),
        Some(BehavioralVerdict::CategoryFrequency)
    );
    let cfg = config(1, 1, 30);
    assert_eq!(detector.check_with_config(&cfg, "s", "cat", FileRead), None);
    assert_eq!(
        detector.check_with_config(&cfg, "s", "cat", FileRead),
        Some(BehavioralVerdict::ToolFrequency)
    );
}

#[test]
fn unknown_category_never_accumulates_or_limits_distinct_tools() {
    let cfg = config(100, 1, 30);
    let mut detector = BehavioralDetector::from_config(&cfg);
    for id in 0..20 {
        assert_eq!(
            detector.check_or_record("s", &format!("tool{id}"), Unknown),
            None
        );
    }
    assert!(detector.sessions[&("s".into(), cfg)].categories.is_empty());
}

#[test]
fn sessions_and_overlapping_config_snapshots_are_independent() {
    let a = config(1, 100, 30);
    let b = config(2, 100, 30);
    let mut detector = BehavioralDetector::from_config(&a);
    assert_eq!(detector.check_with_config(&a, "a", "tool", Unknown), None);
    assert_eq!(detector.check_with_config(&b, "a", "tool", Unknown), None);
    assert_eq!(
        detector.check_with_config(&a, "a", "tool", Unknown),
        Some(BehavioralVerdict::ToolFrequency)
    );
    assert_eq!(detector.check_with_config(&a, "b", "tool", Unknown), None);
    assert_eq!(detector.check_with_config(&b, "a", "tool", Unknown), None);
    assert_eq!(
        detector.check_with_config(&b, "a", "tool", Unknown),
        Some(BehavioralVerdict::ToolFrequency)
    );
    detector.reset("a");
    assert!(detector.sessions.keys().all(|(id, _)| id == "b"));
    assert_eq!(detector.check_with_config(&a, "a", "tool", Unknown), None);
}

#[test]
fn disabled_mode_never_mutates_state() {
    let mut detector = BehavioralDetector::new(0, 0, 0, false);
    for _ in 0..20 {
        assert_eq!(detector.check_or_record("s", "", Unknown), None);
    }
    assert!(detector.sessions.is_empty());
}

#[test]
fn empty_tool_names_still_obey_tool_threshold() {
    let mut detector = BehavioralDetector::new(1, 100, 30, true);
    assert_eq!(detector.check_or_record("s", "", Unknown), None);
    assert_eq!(
        detector.check_or_record("s", "", Unknown),
        Some(BehavioralVerdict::ToolFrequency)
    );
}

#[test]
fn idle_sessions_and_expired_tool_names_are_reaped() {
    let cfg = config(3, 100, 30);
    let mut detector = BehavioralDetector::from_config(&cfg);
    let now = Instant::now();
    detector.check_at(&cfg, "idle", "old", Unknown, now);
    detector.check_at(&cfg, "active", "old", Unknown, now);
    detector.check_at(
        &cfg,
        "active",
        "new",
        Unknown,
        now + Duration::from_secs(31),
    );
    assert!(
        !detector.sessions[&("active".into(), cfg.clone())]
            .tools
            .contains_key("old")
    );
    detector.check_at(
        &cfg,
        "active",
        "new",
        Unknown,
        now + Duration::from_secs(300),
    );
    assert!(!detector.sessions.contains_key(&("idle".into(), cfg)));
}

#[test]
fn long_window_is_not_lost_at_default_idle_timeout() {
    let cfg = config(1, 100, 600);
    let mut detector = BehavioralDetector::from_config(&cfg);
    let now = Instant::now();
    assert_eq!(detector.check_at(&cfg, "s", "tool", Unknown, now), None);
    assert_eq!(
        detector.check_at(&cfg, "s", "tool", Unknown, now + Duration::from_secs(301)),
        Some(BehavioralVerdict::ToolFrequency)
    );
    assert_eq!(
        detector.check_at(&cfg, "s", "tool", Unknown, now + Duration::from_secs(600)),
        None
    );
}

#[test]
fn category_window_expires_at_exact_boundary() {
    let cfg = config(100, 1, 30);
    let mut detector = BehavioralDetector::from_config(&cfg);
    let now = Instant::now();
    assert_eq!(detector.check_at(&cfg, "s", "a", FileRead, now), None);
    assert_eq!(
        detector.check_at(&cfg, "s", "b", FileRead, now + Duration::from_secs(29)),
        Some(BehavioralVerdict::CategoryFrequency)
    );
    assert_eq!(
        detector.check_at(&cfg, "s", "b", FileRead, now + Duration::from_secs(30)),
        None
    );
}

#[test]
fn config_defaults_roundtrip_and_invalid_bounds() {
    use crate::config::{LoopPreventionConfig, ModelWardenConfig, validate_config};
    let defaults: LoopPreventionConfig = serde_json::from_str("{}").unwrap();
    assert!(defaults.enabled);
    assert!(!defaults.behavioral.enabled);
    assert_eq!(
        (
            defaults.behavioral.max_tool_calls,
            defaults.behavioral.max_category_calls,
            defaults.behavioral.window_secs
        ),
        (8, 6, 30)
    );
    let partial: LoopPreventionConfig =
        serde_json::from_str(r#"{"behavioral":{"max_tool_calls":10,"window_secs":60}}"#).unwrap();
    assert_eq!(partial.behavioral.max_tool_calls, 10);
    assert_eq!(partial.behavioral.max_category_calls, 6);
    assert_eq!(partial.behavioral.window_secs, 60);
    let mut base = ModelWardenConfig::default_valid();
    base.loop_prevention.behavioral = config(8, 6, 30);
    let loaded: ModelWardenConfig =
        serde_json::from_str(&serde_json::to_string(&base).unwrap()).unwrap();
    assert_eq!(
        loaded.loop_prevention.behavioral,
        base.loop_prevention.behavioral
    );
    for key in ["max_tool_calls", "max_category_calls", "window_secs"] {
        let mut json = serde_json::to_value(&base).unwrap();
        json["loop_prevention"]["behavioral"][key] = 0.into();
        let invalid: ModelWardenConfig = serde_json::from_value(json).unwrap();
        assert!(
            validate_config(&invalid)
                .unwrap_err()
                .to_string()
                .contains(&format!("loop_prevention.behavioral.{key}"))
        );
    }
}

#[test]
fn verdict_machine_labels_are_stable() {
    for (verdict, label) in [
        (BehavioralVerdict::ToolFrequency, "tool_frequency"),
        (BehavioralVerdict::CategoryFrequency, "category_frequency"),
    ] {
        assert_eq!(verdict.to_string(), label);
        assert_eq!(serde_json::to_value(verdict).unwrap(), label);
    }
}

#[test]
fn unknown_category_is_never_read_only_exempt() {
    let cfg = config(2, 100, 30);
    let mut detector = BehavioralDetector::from_config(&cfg);
    assert_eq!(
        detector.check_with_policy(&cfg, "s", "acme__read", Unknown, true),
        None
    );
    assert_eq!(
        detector.check_with_policy(&cfg, "s", "acme__read", Unknown, true),
        None
    );
    assert_eq!(
        detector.check_with_policy(&cfg, "s", "acme__read", Unknown, true),
        Some(BehavioralVerdict::ToolFrequency)
    );
    // Verified read-only categories remain exempt when policy allows.
    for _ in 0..5 {
        assert_eq!(
            detector.check_with_policy(&cfg, "s", "read_file", FileRead, true),
            None
        );
    }
}

#[test]
fn gc_is_amortized_and_bounds_session_cardinality() {
    let cfg = config(5, 100, 30);
    let mut detector = BehavioralDetector::from_config(&cfg);
    let now = Instant::now();
    for i in 0..=MAX_TRACKED_BEHAVIORAL_SESSIONS + 5 {
        detector.check_at(&cfg, &format!("s-{i}"), "t", Unknown, now);
    }
    assert!(detector.sessions.len() <= MAX_TRACKED_BEHAVIORAL_SESSIONS);
}
