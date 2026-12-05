use std::{path::Path, process::Command};

use mw_core::{
    allocations::*, config::ModelWardenConfig, sensitive_file::write_sensitive_file_sync,
};
use serde_json::Value;

fn execute(path: &Path, args: &[&str]) -> Value {
    let output = Command::new(env!("CARGO_BIN_EXE_mw-proxy"))
        .arg("--config")
        .arg(path)
        .args(args)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.stderr.is_empty());
    serde_json::from_slice(&output.stdout).unwrap()
}

#[test]
fn disabled_inspection_never_opens_the_broken_sidecar_or_starts_proxy_services() {
    let root = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let path = root.path().join("config.json");
    let config = ModelWardenConfig::default_valid();
    write_sensitive_file_sync(&path, &serde_json::to_vec(&config).unwrap()).unwrap();
    let sidecar = mw_proxy::allocations_runtime::sidecar_path(&path);
    std::fs::create_dir(&sidecar).unwrap();
    let before = std::fs::read(&path).unwrap();
    let result = execute(&path, &["--check-allocation", "pwd"]);
    assert_eq!(result["status"], "disabled");
    assert_eq!(std::fs::read(&path).unwrap(), before);
    assert!(sidecar.is_dir());
    assert_eq!(std::fs::read_dir(root.path()).unwrap().count(), 2);
}

#[test]
fn exact_parts_templates_and_canonical_route_inspection_preserve_all_saved_bytes() {
    let root = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let path = root.path().join("config.json");
    let mut config = ModelWardenConfig::default_valid();
    config.allocations.enabled = true;
    config.wrapper_runtime.workspace_root = root.path().display().to_string();
    write_sensitive_file_sync(&path, &serde_json::to_vec(&config).unwrap()).unwrap();
    let store = AllocationStore::new(config.allocations.clone()).unwrap();
    for (pattern, kind, scope) in [
        ("pwd", AllocationKind::Exact, None),
        ("echo {ident}", AllocationKind::Template, Some("route-a")),
    ] {
        store
            .apply(
                store.snapshot().version,
                AllocationMutation::AddManual(AllocationDraft {
                    tool_name: "bash".into(),
                    kind,
                    pattern: pattern.into(),
                    verdict: AllocationVerdict::Ask,
                    confidence: 90,
                    risk_tier: 1,
                    pinned: false,
                    route_scope: scope.map(str::to_owned),
                }),
                chrono::Utc::now(),
            )
            .unwrap();
    }
    let sidecar = mw_proxy::allocations_runtime::sidecar_path(&path);
    write_sensitive_file_sync(
        &sidecar,
        &serde_json::to_vec(&store.snapshot().document).unwrap(),
    )
    .unwrap();
    let config_before = std::fs::read(&path).unwrap();
    let sidecar_before = std::fs::read(&sidecar).unwrap();
    let result = execute(
        &path,
        &[
            "--check-allocation",
            "pwd && echo row",
            "--route",
            "route-a",
        ],
    );
    assert_eq!(result["status"], "inspected");
    assert!(result["whole_exact"].is_null());
    assert!(result["whole_template"].is_null());
    assert_eq!(result["parts"][0]["exact"]["verdict"], "ask");
    assert_eq!(result["parts"][1]["template"]["verdict"], "ask");
    assert_eq!(result["enforcement_active"], false);
    let unscoped = execute(&path, &["--check-allocation", "echo row"]);
    assert!(unscoped["whole_template"].is_null());
    let unsupported = execute(
        &path,
        &[
            "--check-allocation",
            "if true; then echo yes; fi",
            "--route",
            "route-a",
        ],
    );
    assert_eq!(unsupported["status"], "inspected");
    assert!(!unsupported["parse_error"].is_null());
    assert_eq!(unsupported["template_available"], false);
    assert_eq!(std::fs::read(&path).unwrap(), config_before);
    assert_eq!(std::fs::read(&sidecar).unwrap(), sidecar_before);
    assert_eq!(std::fs::read_dir(root.path()).unwrap().count(), 2);
}

#[test]
fn inspection_rejects_serve_or_initialization_flags_before_any_filesystem_work() {
    let root = mw_core::sensitive_file::private_test_tempdir().unwrap();
    for extra in [vec!["--init"], vec!["--tui"], vec!["--port", "3758"]] {
        let output = Command::new(env!("CARGO_BIN_EXE_mw-proxy"))
            .arg("--config")
            .arg(root.path().join("missing.json"))
            .args(["--check-allocation", "pwd"])
            .args(extra)
            .output()
            .unwrap();
        assert!(!output.status.success());
        assert!(String::from_utf8_lossy(&output.stderr).contains("cannot be combined"));
    }
    assert_eq!(std::fs::read_dir(root.path()).unwrap().count(), 0);
}
