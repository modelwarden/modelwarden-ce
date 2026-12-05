use super::*;

#[cfg(target_os = "macos")]
#[test]
fn mixed_case_blocked_prefix_blocks_on_macos() {
    let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    let prefix = root.join("secret");
    std::fs::create_dir(&prefix).unwrap();
    let blocked = prefix.to_str().unwrap().to_string();
    // Keep the leaf missing so canonicalization cannot hide a lexical
    // comparison regression on a case-insensitive volume.
    let requested = root.join("SECRET/x");
    assert_eq!(
        blocked_prefix_match(requested.to_str().unwrap(), std::slice::from_ref(&blocked)),
        Some(blocked.clone())
    );
    assert_eq!(
        blocked_prefix_match(root.join("SECRET-sibling/x").to_str().unwrap(), &[blocked]),
        None
    );
}

#[cfg(target_os = "linux")]
#[test]
fn mixed_case_blocked_prefix_does_not_block_on_linux() {
    let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    let prefix = root.join("secret");
    std::fs::create_dir(&prefix).unwrap();
    let blocked = prefix.to_str().unwrap().to_string();
    assert_eq!(
        blocked_prefix_match(
            root.join("SECRET/x").to_str().unwrap(),
            std::slice::from_ref(&blocked)
        ),
        None
    );
    assert_eq!(
        blocked_prefix_match(
            root.join("secret/x").to_str().unwrap(),
            std::slice::from_ref(&blocked)
        ),
        Some(blocked.clone())
    );
    assert_eq!(
        blocked_prefix_match(root.join("secret-sibling/x").to_str().unwrap(), &[blocked]),
        None
    );
}
