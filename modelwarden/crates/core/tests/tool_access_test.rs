use mw_core::{
    config::{ModelWardenConfig, ToolAccessConfig, validate_config},
    tool_access::ToolAccessPolicy,
};
use serde_json::json;

fn policy(value: serde_json::Value) -> ToolAccessConfig {
    serde_json::from_value(value).unwrap()
}

#[test]
fn tool_access_deny_precedence_and_first_reason_are_stable() {
    let config = policy(
        json!({"allow_rules":[{"tool_name_pattern":"*"}], "deny_rules":[
            {"tool_name_pattern":"exec_*","source_provider_pattern":"mcp:untrusted","reason":"first"},
            {"tool_name_pattern":"*","reason":"second"}
        ]}),
    );
    let engine = ToolAccessPolicy::new(&config);
    assert_eq!(
        engine
            .evaluate("exec_shell", Some("mcp:untrusted"))
            .as_deref(),
        Some("tool_access_denied: first")
    );
    assert_eq!(
        engine.evaluate("exec_shell", Some("openai")).as_deref(),
        Some("tool_access_denied: second")
    );
}

#[test]
fn tool_access_allowlist_requires_both_names_and_sources() {
    let config = policy(
        json!({"allow_rules":[{"tool_name_pattern":"READ_*","source_provider_pattern":"MCP:docs-*"}]}),
    );
    let engine = ToolAccessPolicy::new(&config);
    assert!(
        engine
            .evaluate("read_file", Some("mcp:docs-local"))
            .is_none()
    );
    for (name, source) in [
        ("write_file", Some("mcp:docs-local")),
        ("read_file", Some("openai")),
        ("read_file", None),
    ] {
        assert_eq!(
            engine.evaluate(name, source).as_deref(),
            Some("tool_access_denied: no matching allow rule")
        );
    }
}

#[test]
fn tool_access_empty_rules_and_source_wildcards_preserve_compatibility() {
    let empty = ToolAccessConfig::default();
    assert!(
        ToolAccessPolicy::new(&empty)
            .evaluate("any", None)
            .is_none()
    );
    for source in ["", "*", "***"] {
        let config = policy(
            json!({"deny_rules":[{"tool_name_pattern":"bash","source_provider_pattern":source}]}),
        );
        let engine = ToolAccessPolicy::new(&config);
        assert!(engine.evaluate("bash", None).is_some());
        assert!(engine.evaluate("read_file", None).is_none());
    }
}

#[test]
fn tool_access_missing_provenance_cannot_evade_source_restrictions() {
    let config = policy(
        json!({"allow_rules":[{"tool_name_pattern":"*"}],"deny_rules":[{"tool_name_pattern":"docs:exec_*","source_provider_pattern":"mcp:docs"}]}),
    );
    let engine = ToolAccessPolicy::new(&config);
    assert_eq!(
        engine.evaluate("exec_shell", None).as_deref(),
        Some("tool_access_denied: trusted source unavailable")
    );
    assert!(engine.evaluate("exec_shell", Some("mcp:docs")).is_some());
    assert!(engine.evaluate("exec_shell", Some("mcp:other")).is_none());
}

#[test]
fn tool_access_mcp_qualification_uses_supplied_trusted_server() {
    let unscoped = policy(json!({"allow_rules":[{"tool_name_pattern":"docs:read_*"}]}));
    assert!(
        ToolAccessPolicy::new(&unscoped)
            .evaluate("docs:read_file", Some("mcp:other"))
            .is_some()
    );
    let config = policy(
        json!({"allow_rules":[{"tool_name_pattern":"docs:read_*","source_provider_pattern":"mcp:docs"}]}),
    );
    let engine = ToolAccessPolicy::new(&config);
    assert!(engine.evaluate("read_file", Some("mcp:docs")).is_none());
    assert!(engine.evaluate("read_file", Some("mcp:other")).is_some());
    assert!(
        engine
            .evaluate("docs:read_file", Some("mcp:other"))
            .is_some()
    );
    let literal = policy(json!({"deny_rules":[{"tool_name_pattern":"read.[?]"}]}));
    assert!(
        ToolAccessPolicy::new(&literal)
            .evaluate("read.[?]", Some("openai"))
            .is_some()
    );
    assert!(
        ToolAccessPolicy::new(&literal)
            .evaluate("read.foo", Some("openai"))
            .is_none()
    );
}

#[test]
fn tool_access_bare_tool_patterns_cannot_match_server_names() {
    let config = policy(
        json!({"allow_rules":[{"tool_name_pattern":"trusted_*","source_provider_pattern":"mcp:*"}]}),
    );
    let engine = ToolAccessPolicy::new(&config);
    assert!(
        engine
            .evaluate("read_file", Some("mcp:trusted_server"))
            .is_some(),
        "server label must not satisfy a bare tool allow pattern"
    );
    assert!(
        engine
            .evaluate("trusted_read", Some("mcp:untrusted"))
            .is_none()
    );
}

#[test]
fn tool_access_config_round_trip_validation_and_typo_rejection() {
    let mut config = ModelWardenConfig::default_valid();
    config.tool_access = policy(
        json!({"allow_rules":[{"tool_name_pattern":"read_*"}],"deny_rules":[{"tool_name_pattern":"write_*","source_provider_pattern":"mcp:docs","reason":"read-only"}]}),
    );
    validate_config(&config).unwrap();
    let restored: ModelWardenConfig =
        serde_json::from_slice(&serde_json::to_vec(&config).unwrap()).unwrap();
    assert_eq!(restored.tool_access, config.tool_access);
    for invalid in [
        json!({"deny_rule":[]}),
        json!({"deny_rules":[{"tool_name_pattern":"*","source_pattern":"openai"}]}),
        json!({"deny_rules":[{"source_provider_pattern":"openai"}]}),
    ] {
        assert!(serde_json::from_value::<ToolAccessConfig>(invalid).is_err());
    }
    for blank in ["", "  ", "\t\n"] {
        config.tool_access.deny_rules[0].tool_name_pattern = blank.into();
        assert!(
            validate_config(&config)
                .unwrap_err()
                .to_string()
                .contains("tool_access.deny_rules[0].tool_name_pattern")
        );
    }
}

#[test]
fn tool_access_has_a_distinct_exclusion_stage() {
    let exclusions = mw_core::config::StageExclusionsConfig {
        tool_access: vec!["/tmp/synthetic/".into()],
        ..Default::default()
    };
    assert!(mw_core::policy_rules::check_stage_exclusion(
        "/tmp/synthetic/file",
        "tool_access",
        &exclusions
    ));
    assert!(!mw_core::policy_rules::check_stage_exclusion(
        "/tmp/synthetic/file",
        "heuristic",
        &exclusions
    ));
    assert!(!mw_core::policy_rules::check_stage_exclusion(
        "/tmp/elsewhere",
        "tool_access",
        &exclusions
    ));
}
