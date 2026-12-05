use mw_core::config::{ConfigError, ModelWardenConfig, validate_config};

#[test]
fn tildeworkspace_root_is_rejected_with_guidance() {
    let config = serde_json::json!({
        "version": "t14",
        "heuristics_only": true,
        "route": {},
        "wrapper_runtime": {"mode": "loopback", "workspace_root": "~/work"},
        "judge": {"provider_chain": []},
        "audit": {"log_dir": "/tmp"}
    });
    let parsed: ModelWardenConfig = serde_json::from_value(config).unwrap();
    match validate_config(&parsed) {
        Err(ConfigError::Validation(errors)) => {
            assert!(
                errors.iter().any(|e| e.contains("must not start with '~'")),
                "got {errors:?}"
            );
        }
        other => panic!("expected validation errors, got {other:?}"),
    }

    // An absolute path stays fine.
    let ok: ModelWardenConfig = serde_json::from_value(serde_json::json!({
        "version": "t14",
        "heuristics_only": true,
        "route": {},
        "wrapper_runtime": {"mode": "loopback", "workspace_root": "/home/user/work"},
        "judge": {"provider_chain": []},
        "audit": {"log_dir": "/tmp"}
    }))
    .unwrap();
    assert!(validate_config(&ok).is_ok());
}
