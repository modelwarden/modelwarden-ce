use mw_core::{
    config::{McpServerConfig, ModelWardenConfig},
    credentials::{
        CredentialError, SecretReference,
        dashboard_authentication_change_requires_dedicated_operation,
    },
    mcp_credentials::PreparedMcpChildCredentials,
};
use serde_json::json;

fn server(value: serde_json::Value) -> McpServerConfig {
    serde_json::from_value(value).unwrap()
}

#[test]
fn legacy_literals_keep_exact_empty_and_whitespace_values_without_new_json_fields() {
    let config = server(
        json!({"name":"local","command":["program",""," a\n b "],"env":{"EMPTY":"","ODD":" a\n b "}}),
    );
    assert!(config.validate_launch().is_empty());
    let prepared = PreparedMcpChildCredentials::prepare_sync(&config).unwrap();
    assert_eq!(prepared.command(), config.command);
    assert_eq!(prepared.environment(), &config.env);
    let saved = serde_json::to_value(&config).unwrap();
    assert!(saved.get("command_refs").is_none());
    assert!(saved.get("env_refs").is_none());
    for debug in [format!("{config:?}"), format!("{prepared:?}")] {
        assert!(!debug.contains("program"));
        assert!(!debug.contains(" a\\n b "));
    }
}

#[test]
fn invalid_launch_coordinates_fail_before_source_resolution_with_safe_diagnostics() {
    let invalid = [
        json!({"command":[]}),
        json!({"command":[""]}),
        json!({"command":["program","nul\u{0000}canary"]}),
        json!({"command":["program"],"command_refs":{"1":{"kind":"file","path":"/private/canary"}}}),
        json!({"command":["inline-canary"],"command_refs":{"0":{"kind":"file","path":"/private/canary"}}}),
        json!({"command":[""],"command_refs":{"0":{"kind":"file","path":"relative-canary"}}}),
        json!({"command":["program"],"env":{"BAD=canary":"value"}}),
        json!({"command":["program"],"env":{" ":"value"}}),
        json!({"command":["program"],"env":{"NUL":"nul\u{0000}canary"}}),
        json!({"command":["program"],"env":{"A":""},"env_refs":{"A":{"kind":"environment","name":"CANARY_SOURCE"}}}),
        json!({"command":["program"],"env_refs":{"A":{"kind":"environment","name":"bad-canary.name"}}}),
    ];
    for value in invalid {
        let config = server(value);
        let errors = config.validate_launch();
        assert!(!errors.is_empty());
        assert!(!errors.join(" ").contains("canary"));
        assert_eq!(
            PreparedMcpChildCredentials::prepare_sync(&config).unwrap_err(),
            CredentialError::InvalidReference
        );
    }
    for index in ["-1", "abc", "184467440737095516160"] {
        assert!(serde_json::from_value::<McpServerConfig>(json!({"command":[""],"command_refs":{index:{"kind":"file","path":"/private/source"}}})).is_err());
    }
}

#[test]
fn ordinary_source_mutations_require_dedicated_operations_but_names_bind_reordering() {
    let mut old = ModelWardenConfig::default_valid();
    old.mcp_gateway.servers = vec![
        server(
            json!({"name":"first","command":["program", ""],"command_refs":{"1":{"kind":"file","path":"/private/one"}}}),
        ),
        server(
            json!({"name":"second","command":["program"],"env_refs":{"A":{"kind":"environment","name":"MCP_A"}}}),
        ),
    ];
    let mut candidate = old.clone();
    candidate.mcp_gateway.servers.reverse();
    assert!(!dashboard_authentication_change_requires_dedicated_operation(&old, &candidate));
    candidate.mcp_gateway.servers[0].env_refs.insert(
        "A".into(),
        SecretReference::Environment {
            name: "MCP_B".into(),
        },
    );
    assert!(dashboard_authentication_change_requires_dedicated_operation(&old, &candidate));
    candidate = old.clone();
    candidate.mcp_gateway.servers[0].command_refs.clear();
    assert!(dashboard_authentication_change_requires_dedicated_operation(&old, &candidate));
    candidate = old.clone();
    candidate.mcp_gateway.servers.remove(0);
    assert!(dashboard_authentication_change_requires_dedicated_operation(&old, &candidate));
    // Removing an ordinary server must remain possible without a credential operation.
    let mut with_plain = old.clone();
    with_plain
        .mcp_gateway
        .servers
        .push(server(json!({"name":"plain","command":["program"]})));
    assert!(!dashboard_authentication_change_requires_dedicated_operation(&with_plain, &old));
    assert!(
        dashboard_authentication_change_requires_dedicated_operation(
            &ModelWardenConfig::default_valid(),
            &old
        )
    );
}

#[cfg(unix)]
#[test]
fn prepared_sources_are_exact_retained_private_and_debug_safe() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let path = dir.path().join("source-coordinate-canary");
    std::fs::write(&path, " credential-A\n ").unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let config = server(
        json!({"name":"local","command":["program",""],"command_refs":{"1":{"kind":"file","path":path}},"env_refs":{"REFERENCED":{"kind":"file","path":path}}}),
    );
    let saved = serde_json::to_value(&config).unwrap();
    let first = PreparedMcpChildCredentials::prepare_sync(&config).unwrap();
    std::fs::write(&path, "credential-B").unwrap();
    let second = PreparedMcpChildCredentials::prepare_sync(&config).unwrap();
    assert_eq!(first.command()[1], " credential-A\n ");
    assert_eq!(first.environment()["REFERENCED"], " credential-A\n ");
    assert_eq!(second.command()[1], "credential-B");
    assert_eq!(second.environment()["REFERENCED"], "credential-B");
    std::fs::remove_file(&path).unwrap();
    assert_eq!(
        PreparedMcpChildCredentials::prepare_sync(&config).unwrap_err(),
        CredentialError::Unavailable
    );
    assert_eq!(first.command()[1], " credential-A\n ");
    assert_eq!(serde_json::to_value(&config).unwrap(), saved);
    for debug in [format!("{config:?}"), format!("{first:?}")] {
        for secret in ["source-coordinate-canary", "credential-A", "credential-B"] {
            assert!(!debug.contains(secret));
        }
    }
    std::fs::write(&path, "unsafe").unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(PreparedMcpChildCredentials::prepare_sync(&config).is_err());
    let link = dir.path().join("source-link");
    std::os::unix::fs::symlink(&path, &link).unwrap();
    let mut symlink = config.clone();
    symlink
        .command_refs
        .insert(1, SecretReference::File { path: link });
    assert!(PreparedMcpChildCredentials::prepare_sync(&symlink).is_err());
}
