//! Integration tests for `#16b chochin` universal path-scoped JIT ADR &
//! cold-edit pause governance (`mw_core::adr_governance`), including live
//! verification of the 3 ModelWarden CE pilot ADRs under `docs/chochin/adr/`.

use std::fs;
use std::path::{Path, PathBuf};

use mw_core::adr_governance::{AdrSessionTracker, AdrWriteDecision, discover_adrs, glob_matches};
use tempfile::tempdir;

fn repo_root_with_pilot_adrs() -> PathBuf {
    // CARGO_MANIFEST_DIR = <repo>/modelwarden/crates/core -> ../../../ = <repo>
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../..")
        .canonicalize()
        .expect("canonical repo root")
}

#[test]
fn real_pilot_adrs_parse_and_govern_modelwarden_paths() {
    let root = repo_root_with_pilot_adrs();
    let docs = discover_adrs(&root);
    let pilot_paths: Vec<&str> = docs
        .iter()
        .filter(|d| d.relative_path.starts_with("docs/chochin/adr/"))
        .map(|d| d.relative_path.as_str())
        .collect();
    assert_eq!(
        pilot_paths,
        vec![
            "docs/chochin/adr/0001-pure-rust-crypto-dependency-floor.md",
            "docs/chochin/adr/0002-portability-and-domain-invariants.md",
            "docs/chochin/adr/0003-fail-closed-hooks-and-sentinels.md",
        ]
    );
    assert!(
        docs.iter()
            .all(|d| d.active && !d.globs.is_empty() && d.sha256.len() == 64)
    );

    let tracker = AdrSessionTracker::new();

    // 1. Reading a TLS/crypto floor file triggers ADR-0001 once, then deduplicates.
    let tls_target = vec!["modelwarden/crates/core/src/tls.rs".to_string()];
    let b1 = tracker.record_read("pilot-sess-1", &root, &tls_target);
    assert_eq!(b1.len(), 1);
    assert_eq!(
        b1[0].relative_path,
        "docs/chochin/adr/0001-pure-rust-crypto-dependency-floor.md"
    );
    assert!(b1[0].one_line.contains("rustls"));
    assert!(
        tracker
            .record_read("pilot-sess-1", &root, &tls_target)
            .is_empty()
    );
    // Warm write after read is allowed immediately.
    assert_eq!(
        tracker.evaluate_write("pilot-sess-1", &root, &tls_target),
        AdrWriteDecision::Allow
    );

    // 2. Cold edit to a hook/wrapper file pauses with ADR-0003, then allows retry.
    let hook_target = vec!["modelwarden/crates/core/src/command_facts/wrappers.rs".to_string()];
    let cold = tracker.evaluate_write("pilot-sess-2", &root, &hook_target);
    match cold {
        AdrWriteDecision::PauseColdEdit { adrs, message } => {
            assert_eq!(adrs.len(), 1);
            assert_eq!(
                adrs[0].relative_path,
                "docs/chochin/adr/0003-fail-closed-hooks-and-sentinels.md"
            );
            assert!(message.contains("docs/chochin/adr/0003-fail-closed-hooks-and-sentinels.md"));
            assert!(message.contains("first and retry the edit"));
        }
        AdrWriteDecision::Allow => panic!("cold edit to wrappers.rs must pause"),
    }
    assert_eq!(
        tracker.evaluate_write("pilot-sess-2", &root, &hook_target),
        AdrWriteDecision::Allow
    );

    // 3. Cold edit to a plugin file triggers ADR-0002 (portability & domain invariants).
    let plugin_target = vec!["modelwarden/plugins/hermes_plugin/install.py".to_string()];
    let plugin_cold = tracker.evaluate_write("pilot-sess-3", &root, &plugin_target);
    match plugin_cold {
        AdrWriteDecision::PauseColdEdit { adrs, message } => {
            assert_eq!(adrs.len(), 1);
            assert_eq!(
                adrs[0].relative_path,
                "docs/chochin/adr/0002-portability-and-domain-invariants.md"
            );
            assert!(message.contains("modelwarden.ai"));
        }
        AdrWriteDecision::Allow => panic!("cold edit to plugin file must pause"),
    }
}

#[test]
fn multi_root_adrs_handle_absolute_paths_content_updates_and_multiple_matches() {
    let dir = tempdir().unwrap();
    let root = dir.path();

    fs::create_dir_all(root.join("docs/chochin/adr")).unwrap();
    fs::create_dir_all(root.join(".agents/rules")).unwrap();
    fs::create_dir_all(root.join(".claude/rules")).unwrap();
    fs::create_dir_all(root.join("src/auth")).unwrap();
    fs::write(root.join("src/auth/token.rs"), "pub fn verify() {}\n").unwrap();

    fs::write(
        root.join("docs/chochin/adr/0001-auth.md"),
        "---\ntitle: Auth Contract\nstatus: active\nsummary: Always validate signatures.\npaths: [\"src/auth/**\"]\n---\nBody\n",
    )
    .unwrap();
    fs::write(
        root.join(".agents/rules/rust-safety.md"),
        "---\ntitle: Rust Safety\nstatus: active\nsummary: Avoid unsafe blocks.\nglobs:\n  - \"**/*.rs\"\n---\nBody\n",
    )
    .unwrap();
    fs::write(
        root.join(".claude/rules/draft-only.md"),
        "---\ntitle: Draft Rule\nstatus: draft\nsummary: Should not fire.\npaths: [\"**\"]\n---\nBody\n",
    )
    .unwrap();

    assert!(glob_matches("**/*.rs", "src/auth/token.rs"));

    let tracker = AdrSessionTracker::new();
    let abs_target = vec![
        root.join("src/auth/token.rs")
            .to_string_lossy()
            .into_owned(),
    ];

    // Cold edit matches both active ADRs (ignores draft rule).
    let decision = tracker.evaluate_write("multi-sess", root, &abs_target);
    match decision {
        AdrWriteDecision::PauseColdEdit { adrs, message } => {
            assert_eq!(adrs.len(), 2);
            assert!(message.contains(".agents/rules/rust-safety.md"));
            assert!(message.contains("docs/chochin/adr/0001-auth.md"));
            assert!(message.contains("first and retry the edit"));
        }
        AdrWriteDecision::Allow => panic!("expected PauseColdEdit for 2 active ADRs"),
    }

    // Informed retry succeeds immediately.
    assert_eq!(
        tracker.evaluate_write("multi-sess", root, &abs_target),
        AdrWriteDecision::Allow
    );

    // Updating one ADR file invalidates its hash and pauses again ONLY for the changed ADR.
    fs::write(
        root.join("docs/chochin/adr/0001-auth.md"),
        "---\ntitle: Auth Contract v2\nstatus: active\nsummary: Require constant-time comparison.\npaths: [\"src/auth/**\"]\n---\nBody v2\n",
    )
    .unwrap();
    let after_update = tracker.evaluate_write("multi-sess", root, &abs_target);
    match after_update {
        AdrWriteDecision::PauseColdEdit { adrs, message } => {
            assert_eq!(adrs.len(), 1);
            assert_eq!(adrs[0].relative_path, "docs/chochin/adr/0001-auth.md");
            assert!(message.contains("Require constant-time comparison."));
        }
        AdrWriteDecision::Allow => panic!("updated ADR must pause cold edit again"),
    }
}
