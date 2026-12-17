//! Community Edition Pro+ boundary tests for `mw-proxy ha`.
//!
//! Verifies that `mw-proxy ha ...` (both `check` and `serve`, with or without
//! `--config`) fails closed with exit code `1` and the commercial Pro/Enterprise
//! license notice on stderr.

use std::process::Command;

use mw_core::sensitive_file::{private_test_tempdir, write_sensitive_file_sync};
use mw_proxy::ha_ingress::{HA_LICENSE_REQUIRED_MESSAGE, HaAction, run};

#[test]
fn mw_proxy_ha_cli_exits_nonzero_with_pro_plus_notice() {
    let dir = private_test_tempdir().expect("private test tempdir");
    let ha_config = dir.path().join("ha.json");
    write_sensitive_file_sync(
        &ha_config,
        br#"{"listen":"127.0.0.1:13758","peers":[{"id":"p1","base_url":"http://127.0.0.1:3758","priority":1}]}"#,
    )
    .expect("write sample ha.json");
    let config_str = ha_config.to_string_lossy().to_string();

    let invocations: Vec<Vec<&str>> = vec![
        vec!["ha"],
        vec!["ha", "check"],
        vec!["ha", "check", "--config", &config_str],
        vec!["ha", "serve"],
        vec!["ha", "serve", "--config", &config_str],
    ];

    for args in invocations {
        let output = Command::new(env!("CARGO_BIN_EXE_mw-proxy"))
            .args(&args)
            .output()
            .expect("spawn mw-proxy binary");

        assert_eq!(
            output.status.code(),
            Some(1),
            "mw-proxy {args:?}: expected exit code 1, got {:?}",
            output.status
        );
        assert!(
            output.stdout.is_empty(),
            "mw-proxy {args:?}: expected empty stdout, got {:?}",
            String::from_utf8_lossy(&output.stdout)
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(
            stderr.trim(),
            HA_LICENSE_REQUIRED_MESSAGE,
            "mw-proxy {args:?}: unexpected stderr notice"
        );
    }
}

#[tokio::test]
async fn ha_ingress_run_api_fails_closed_in_ce() {
    let dir = private_test_tempdir().expect("private test tempdir");
    let ha_config = dir.path().join("ha.json");

    let check_err = run(&HaAction::Check {
        config: ha_config.clone(),
    })
    .await
    .expect_err("ha_ingress::run(Check) must fail in CE");
    assert_eq!(check_err, HA_LICENSE_REQUIRED_MESSAGE);

    let serve_err = run(&HaAction::Serve { config: ha_config })
        .await
        .expect_err("ha_ingress::run(Serve) must fail in CE");
    assert_eq!(serve_err, HA_LICENSE_REQUIRED_MESSAGE);
}
