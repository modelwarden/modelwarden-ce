# Contributing to ModelWarden Community Edition

Contributions — bug fixes, parser/heuristic improvements, host plugin updates, security hardening, and documentation — are welcome.

## Before You Open a Pull Request

1. **Contributor License Agreement ([`CLA.md`](CLA.md)):** Every pull request requires agreeing to [`CLA.md`](CLA.md) so improvements stay open under [`FSL-1.1-ALv2`](LICENSE.md) while allowing inclusion in official binaries and commercial builds. Add `I have read and agree to the ModelWarden CLA (CLA.md).` to your PR description.
2. **Security Vulnerabilities ([`SECURITY.md`](SECURITY.md)):** Never open a public issue or PR containing a live exploit, unpatched bypass, or credential leak. Report security findings privately to `security@modelwarden.ai`.
3. **Architecture & Boundaries:** Read [`ARCHITECTURE.md`](ARCHITECTURE.md) and [`docs/extending-modelwarden.md`](docs/extending-modelwarden.md) before modifying safety pipeline boundaries. Community Edition preserves fail-closed defaults, zero OpenSSL / zero RSA cryptography (pure-Rust `rustls` with hybrid FIPS 203 ML-KEM-768), and clean separation from commercial licensing code.

## Local Development & Checks

Requires **Rust 1.95.0**, Node.js 22+ (for JS/TS host plugins), Python 3.10+ (for Codex plugin), `mkfifo`, and `git` with `--ref-format=reftable`.

```sh
cd modelwarden
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace -- --test-threads=2
```

When modifying host plugins under `modelwarden/plugins/`, run the corresponding plugin test suite as well (for example `node --test` or `python3 -m unittest`).

## Hygiene Rules for PRs

- Never commit API keys, bearer tokens, private keys, or internal hostnames / private LAN IP addresses. Use `example.test` and `api_key_ref` (`"kind": "environment"` or `"kind": "file"`) in tests and examples.
- Do not introduce `openssl`, `openssl-sys`, `native-tls`, `rsa`, `aws-lc-sys`, or `aws-lc-rs` dependencies — `.github/workflows/security.yml` enforces a zero-OpenSSL / zero-RSA dependency graph.
- Update [`docs/configuration.md`](docs/configuration.md) or [`examples/config.example.json`](examples/config.example.json) if you change configuration behavior, and validate JSON changes with `python3 -m json.tool`.
