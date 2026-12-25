// Process-wide cwd and self-spawn fixtures stay out of integration_suite.rs.

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn test_relative_sentinel_paths_match_absolute() {
    const CHILD_ENV: &str = "MW_REG003_RELATIVE_CWD_CHILD";
    const TEST_NAME: &str = "test_relative_sentinel_paths_match_absolute";

    if std::env::var_os(CHILD_ENV).is_some() {
        use mw_core::sensitive_file::SentinelEvaluation;
        use std::os::unix::fs::PermissionsExt;

        let outer = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let cwd = outer.path().join("cwd");
        std::fs::create_dir(&cwd).unwrap();
        std::fs::set_permissions(&cwd, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::env::set_current_dir(&cwd).unwrap();
        let relative = std::path::Path::new("relative.kill");
        let absolute = cwd.join(relative);

        assert!(matches!(
            mw_core::sensitive_file::evaluate_sentinel_file(relative),
            SentinelEvaluation::Absent
        ));
        assert!(matches!(
            mw_core::sensitive_file::evaluate_sentinel_file(&absolute),
            SentinelEvaluation::Absent
        ));
        assert!(!mw_core::sensitive_file::is_verified_sentinel_file(relative).unwrap());

        std::fs::write(relative, "kill").unwrap();
        std::fs::set_permissions(relative, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(matches!(
            mw_core::sensitive_file::evaluate_sentinel_file(relative),
            SentinelEvaluation::VerifiedActive
        ));
        assert!(matches!(
            mw_core::sensitive_file::evaluate_sentinel_file(&absolute),
            SentinelEvaluation::VerifiedActive
        ));
        assert!(mw_core::sensitive_file::is_verified_sentinel_file(relative).unwrap());
        std::env::set_current_dir("/").unwrap();
        return;
    }

    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", TEST_NAME, "--nocapture", "--test-threads=1"])
        .env(CHILD_ENV, "1")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "relative-cwd child failed: status={}\nstdout:\n{}\nstderr:\n{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[cfg(target_os = "linux")]
#[test]
fn test_compat_adapter_never_returns_not_found_for_indeterminate_results() {
    const CHILD_ENV: &str = "MW_REG003_DELETED_CWD_CHILD";
    const TEST_NAME: &str = "test_compat_adapter_never_returns_not_found_for_indeterminate_results";

    if std::env::var_os(CHILD_ENV).is_some() {
        let outer = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let deleted_cwd = outer.path().join("deleted-cwd");
        std::fs::create_dir(&deleted_cwd).unwrap();
        std::env::set_current_dir(&deleted_cwd).unwrap();
        std::fs::remove_dir(&deleted_cwd).unwrap();

        let error = mw_core::sensitive_file::is_verified_sentinel_file(std::path::Path::new(
            "relative.kill",
        ))
        .expect_err("a deleted cwd makes the relative sentinel result indeterminate");
        assert_ne!(
            error.kind(),
            std::io::ErrorKind::NotFound,
            "legacy Err(NotFound) => absent callers would fail open on an indeterminate result"
        );
        return;
    }

    // CWD is process-wide. Run the deleted-cwd fixture in a child so parallel
    // tests in the parent never observe a changed or deleted working directory.
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", TEST_NAME, "--nocapture", "--test-threads=1"])
        .env(CHILD_ENV, "1")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "deleted-cwd child failed: status={}\nstdout:\n{}\nstderr:\n{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}
