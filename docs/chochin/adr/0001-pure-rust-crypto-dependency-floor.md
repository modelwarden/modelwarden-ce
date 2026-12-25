---
id: mw-adr-0001
title: Pure-Rust Cryptography and Zero-OpenSSL/Zero-RSA Dependency Floor
status: active
summary: Enforce pure-Rust rustls + ring + fips203 with zero OpenSSL, native-tls, aws-lc, or RSA crates across Cargo.toml, Cargo.lock, deny.toml, and TLS paths.
paths:
  - Cargo.toml
  - modelwarden/Cargo.toml
  - modelwarden/Cargo.lock
  - deny.toml
  - .github/workflows/security.yml
  - crates/core/src/tls*
  - modelwarden/crates/core/src/tls*
  - crates/proxy/src/tls*
  - modelwarden/crates/proxy/src/tls*
  - crates/proxy/tests/dependency_security_floor_test.rs
  - modelwarden/crates/proxy/tests/dependency_security_floor_test.rs
---

# ADR-0001: Pure-Rust Cryptography and Zero-OpenSSL/Zero-RSA Dependency Floor

## Context

ModelWarden Community Edition builds across Linux, macOS, and Windows with strict cryptographic hygiene enforced by `deny.toml`, `.github/workflows/security.yml`, and `dependency_security_floor_test.rs`. Accidentally pulling in `openssl`, `native-tls`, `aws-lc-*`, or `rsa` via default crate features breaks cross-platform reproducibility and violates the published security posture.

## Decision

1. **Zero OpenSSL / native-tls / aws-lc / RSA:** Never introduce `openssl`, `openssl-sys`, `native-tls`, `aws-lc-sys`, `aws-lc-rs`, or `rsa` anywhere in `Cargo.toml` or `Cargo.lock`.
2. **Pure-Rust TLS & post-quantum stack:** Use `rustls` with `ring` and `fips203` (ML-KEM-768) exclusively; disable default features on HTTP/SMTP clients (`reqwest`, `lettre`) whenever defaults would pull in native TLS.
3. **Audit & license policy:** Keep `cargo audit --deny unsound --deny yanked` and `cargo deny check advisories bans sources licenses` passing with zero unapproved exceptions.
