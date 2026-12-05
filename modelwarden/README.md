# ModelWarden Proxy (Community Edition 0.2.0) — Rust Workspace

This directory contains the Rust workspace (`mw-core`, `mw-proxy`, `mw-wrapper`) and standalone host plugins (`plugins/`) for **ModelWarden Community Edition `0.2.0`** on **Linux and macOS (Apple Silicon & Intel)**. Prebuilt native Windows x64 binaries and commercial desktop editions are available at [modelwarden.ai](https://modelwarden.ai).

See the top-level documentation for full capabilities, limitations, configuration examples, and host plugin setup:

- [Overview & Quickstart](../README.md)
- [Configuration Reference](../docs/configuration.md)
- [Wrapper File Inspection & TLS](../docs/wrapper-file-access.md)
- [Architecture & Safety Pipeline](../ARCHITECTURE.md)
- [Security Policy](../SECURITY.md)
- [Source License (`FSL-1.1-ALv2`)](../LICENSE.md)
- [Third-Party Notices](../THIRD_PARTY_NOTICES.md)

## Quick Build & Verification

Requires **Rust 1.95.0** plus:
- **Linux:** C compiler/linker and `make` (`sudo apt-get install build-essential` on Debian/Ubuntu, or `sudo dnf install gcc make` on Fedora/RHEL).
- **macOS (Apple Silicon & Intel):** Xcode Command Line Tools (`xcode-select --install`).

TLS 1.3 uses pure-Rust `rustls` + `ring` + `fips203` (**FIPS 203 ML-KEM-768** hybrid `X25519MLKEM768`) with **zero OpenSSL / `libssl-dev` dependency**, so `cargo build --locked --release -p mw-proxy --bin mw-proxy` works cleanly on **macOS Apple Silicon** without Homebrew OpenSSL:

```sh
cargo build --locked --release -p mw-proxy --bin mw-proxy
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace -- --test-threads=2
```

Use an isolated account or temporary config directory when running tests so they start without touching a live proxy configuration.
