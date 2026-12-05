use std::path::PathBuf;

#[test]
fn mw_proxy_binary_is_available_for_deployment_artifacts() {
    let binary = PathBuf::from(
        std::env::var("CARGO_BIN_EXE_mw-proxy")
            .expect("Cargo should expose the mw-proxy binary path to integration tests"),
    );

    assert!(
        binary.exists(),
        "deployment artifacts expect a runnable mw-proxy binary"
    );
}
