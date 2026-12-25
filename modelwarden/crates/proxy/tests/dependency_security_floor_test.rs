//! Automated dependency security floor, zero-OpenSSL/RSA, and Security CI
//! workflow integrity gate for ModelWarden Community Edition.
//!
//! Runs on every `cargo test` invocation so crate CVE regressions, yanked
//! crates, forbidden crypto crates, or broken CI workflow configs are caught
//! locally before any commit or push.

use std::collections::BTreeMap;
use std::path::Path;

const FORBIDDEN_CRATES: &[&str] = &[
    "openssl",
    "openssl-sys",
    "native-tls",
    "rsa",
    "aws-lc-sys",
    "aws-lc-rs",
];

const MIN_SECURITY_FLOORS: &[(&str, (u64, u64, u64), &str)] = &[
    ("curve25519-dalek", (5, 1, 0), "RUSTSEC-2026-0620"),
    ("ed25519-dalek", (3, 0, 0), "RUSTSEC-2026-0620"),
    ("rustls", (0, 23, 46), "RUSTSEC-2026-0285/0346/0348/0349"),
    ("rustls-webpki", (0, 103, 16), "RUSTSEC-2026-0382"),
    ("webpki-roots", (1, 0, 10), "RUSTSEC-2026-0381"),
    ("serde_json", (1, 0, 157), "RUSTSEC-2026-0649/0650"),
    ("url", (2, 5, 9), "RUSTSEC-2026-0592"),
    ("lettre", (0, 11, 26), "RUSTSEC-2026-0560..0565,0665..0669"),
    ("libsqlite3-sys", (0, 39, 0), "RUSTSEC-2026-0459"),
    ("libz-sys", (1, 1, 33), "RUSTSEC-2026-0418/0544"),
    ("quinn-proto", (0, 11, 19), "RUSTSEC-2026-0338..0524"),
    ("quinn-udp", (0, 5, 16), "RUSTSEC-2026-0538"),
    ("tokio", (1, 53, 3), "RUSTSEC-2026-0386"),
    ("rustix", (1, 1, 6), "RUSTSEC-2026-0486"),
    ("pin-project-lite", (0, 2, 19), "yanked 0.2.17"),
    ("git2", (0, 22, 0), "RUSTSEC-2026-0706"),
];

fn parse_lockfile(raw: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut name: Option<String> = None;
    let mut version: Option<String> = None;

    for raw_line in raw.lines() {
        let line = raw_line.trim();
        if line == "[[package]]" {
            if let (Some(n), Some(v)) = (name.take(), version.take()) {
                out.push((n, v));
            }
            continue;
        }
        if let Some(val) = line.strip_prefix("name = \"")
            && let Some(end) = val.find('"')
        {
            name = Some(val[..end].to_string());
        } else if let Some(val) = line.strip_prefix("version = \"")
            && let Some(end) = val.find('"')
        {
            version = Some(val[..end].to_string());
        }
    }
    if let (Some(n), Some(v)) = (name.take(), version.take()) {
        out.push((n, v));
    }
    out
}

fn parse_semver_triple(v: &str) -> Option<(u64, u64, u64)> {
    let base = v.split(['-', '+']).next()?;
    let mut parts = base.split('.');
    let maj = parts.next()?.parse().ok()?;
    let min = parts.next()?.parse().ok()?;
    let pat = parts.next()?.parse().ok()?;
    Some((maj, min, pat))
}

fn check_lockfile_invariants(raw: &str) -> Vec<String> {
    let pkgs = parse_lockfile(raw);
    let mut violations = Vec::new();
    let mut by_name: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for (name, ver) in &pkgs {
        by_name.entry(name.as_str()).or_default().push(ver.as_str());
    }

    for &forbidden in FORBIDDEN_CRATES {
        if let Some(versions) = by_name.get(forbidden) {
            violations.push(format!(
                "forbidden crypto crate `{forbidden}` present in Cargo.lock: {versions:?}"
            ));
        }
    }

    for &(crate_name, min_ver, advisory) in MIN_SECURITY_FLOORS {
        if let Some(versions) = by_name.get(crate_name) {
            for &ver in versions {
                match parse_semver_triple(ver) {
                    Some(parsed) if parsed >= min_ver => {}
                    _ => violations.push(format!(
                        "`{crate_name}` {ver} violates security floor >= {}.{}.{} ({advisory})",
                        min_ver.0, min_ver.1, min_ver.2
                    )),
                }
            }
        }
    }

    violations
}

#[test]
fn ce_cargo_lock_satisfies_security_floors_and_zero_openssl_rsa() {
    let lock_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../Cargo.lock");
    let raw = std::fs::read_to_string(&lock_path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", lock_path.display()));
    let violations = check_lockfile_invariants(&raw);
    assert!(
        violations.is_empty(),
        "CE Cargo.lock dependency security gate failed:\n{}",
        violations.join("\n")
    );
}

#[test]
fn security_ci_workflow_and_policies_stay_valid_and_strict() {
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
    let workflow = std::fs::read_to_string(repo_root.join(".github/workflows/security.yml"))
        .expect("security.yml must exist");
    assert!(
        !workflow.contains("fluidattacks/sast-action@v1")
            && !workflow.contains("fluidattacks/sca-action@v1"),
        "broken fluidattacks @v1 action tags must not be referenced"
    );
    assert!(
        workflow.contains("config-file: ./.github/codeql/codeql-config.yml"),
        "CodeQL job must wire ./.github/codeql/codeql-config.yml"
    );
    assert!(
        workflow.contains("--deny unsound --deny yanked"),
        "cargo-audit job must fail on unsound and yanked crates"
    );
    assert!(
        workflow.contains("dependency_security_floor_test"),
        "Security CI must run dependency_security_floor_test"
    );

    let codeql_cfg = std::fs::read_to_string(repo_root.join(".github/codeql/codeql-config.yml"))
        .expect("codeql-config.yml must exist");
    assert!(
        codeql_cfg.contains("**/tests/**"),
        "CodeQL config must exclude test trees"
    );

    let deny_toml =
        std::fs::read_to_string(repo_root.join("deny.toml")).expect("deny.toml must exist");
    assert!(
        deny_toml.contains("allow-wildcard-paths = true"),
        "deny.toml must allow workspace path dependencies"
    );
    assert!(
        deny_toml.contains("yanked = \"deny\""),
        "deny.toml must deny yanked crates"
    );

    let audit_toml = std::fs::read_to_string(repo_root.join(".cargo/audit.toml"))
        .expect(".cargo/audit.toml must exist");
    assert!(
        !audit_toml.contains("RUSTSEC-2026-0349") && !audit_toml.contains("RUSTSEC-2026-0620"),
        ".cargo/audit.toml must never ignore real security vulnerabilities"
    );

    for rel in [
        "modelwarden/crates/core/Cargo.toml",
        "modelwarden/crates/wrapper/Cargo.toml",
        "modelwarden/crates/proxy/Cargo.toml",
        "modelwarden/crates/ext-completion-guard/Cargo.toml",
    ] {
        let manifest = std::fs::read_to_string(repo_root.join(rel))
            .unwrap_or_else(|e| panic!("read {rel}: {e}"));
        assert!(
            manifest.contains("publish = false"),
            "{rel} must set `publish = false` so cargo-deny bans allows workspace path deps"
        );
    }
}

#[test]
fn seeded_property_sweep_ce_lockfile_gate_fails_closed() {
    let mut state: u64 = 0xCE02_0000_2026_1208;
    let mut next_u64 = || {
        state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
        state
    };

    for trial in 0..128 {
        let forbidden = FORBIDDEN_CRATES[(next_u64() as usize) % FORBIDDEN_CRATES.len()];
        let errs = check_lockfile_invariants(&format!(
            "[[package]]\nname = \"{forbidden}\"\nversion = \"1.0.0\"\n"
        ));
        assert!(
            !errs.is_empty(),
            "seed=0xCE02_0000_2026_1208 trial={trial}: forbidden `{forbidden}` must fail"
        );

        let (crate_name, (maj, min, pat), _) =
            MIN_SECURITY_FLOORS[(next_u64() as usize) % MIN_SECURITY_FLOORS.len()];
        let bad_ver = if pat > 0 {
            format!("{maj}.{min}.{}", pat - 1)
        } else if min > 0 {
            format!("{maj}.{}.99", min - 1)
        } else {
            format!("{}.99.99", maj.saturating_sub(1))
        };
        let errs = check_lockfile_invariants(&format!(
            "[[package]]\nname = \"{crate_name}\"\nversion = \"{bad_ver}\"\n"
        ));
        assert!(
            !errs.is_empty(),
            "seed=0xCE02_0000_2026_1208 trial={trial}: downgrade `{crate_name}` {bad_ver} must fail"
        );
    }
}
