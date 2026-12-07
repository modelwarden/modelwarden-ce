# Wrapper File Inspection & TLS Cryptography (`mw-wrapper`)

When the heuristic engine flags a shell command or tool call that executes or reads local files (for example `sh ./deploy.sh` or `python3 scripts/check.py`), `mw-proxy` uses `mw-wrapper` (`crates/wrapper/`) and `JudgeFileGuard` (`crates/proxy/src/judge_files/`) to inspect referenced files **read-only** before calling a configured BYO judge.

In **ModelWarden Community Edition**, `mw-wrapper` runs strictly in-process for local workspace inspection. Remote `wrapper serve` (`wss://`) peers are available in the commercial editions at [modelwarden.ai](https://modelwarden.ai).

---

## Local read-only inspection boundaries

- **Workspace-rooted containment:** Relative paths resolve strictly inside the session's reported `cwd` / `workspace_root`; unknown roots refuse relative reads rather than falling back to the proxy's working directory.
- **Safe Unix descriptor traversal (`rustix`):** Opens path components with `O_NOFOLLOW` / `openat` semantics to prevent symlink escapes, hardlink races, FIFO/device-node hangs, and TOCTOU swaps.
- **Credential & protected-file refusal:** Files matching `mw_core::credential_paths` (`.env`, SSH keys, cloud credentials, ModelWarden state/config/audit keys) and untrusted world-writable files are never hydrated to the judge.
- **Bounded reads & secret masking:** File excerpts are size- and line-bounded, and literal API keys/tokens/PEM blocks are masked via `mw_core::judge_mask` before any external judge egress.

---

## Pure-`rustls` TLS 1.3 & Hybrid FIPS 203 ML-KEM-768 (`mw_wrapper::tls`)

`mw-wrapper` also provides the workspace's shared pure-Rust TLS 1.3 crypto provider (`crates/wrapper/src/tls.rs`), built on `tokio-rustls` (`ring`) + `fips203` with **zero OpenSSL, CMake, NASM, or `aws-lc-sys` dependencies**:

- **Default key exchange:** **Hybrid FIPS 203 ML-KEM-768** (`X25519MLKEM768`, `0x11EC`, per `draft-ietf-tls-ecdhe-mlkem`) is preferred first on TLS 1.3 connections, with automatic classical fallback (`X25519`, `SECP256R1`, `SECP384R1`) for peers that do not yet support hybrid post-quantum key exchange.
- **Zero RSA:** Static RSA key-exchange cipher suites are excluded; ModelWarden uses ECDSA P-256 / Ed25519 keys and certificates.
- **Opt-out toggle (`proxy.tls.post_quantum_key_exchange`):** Defaults to `true`. Setting `"post_quantum_key_exchange": false` under `proxy.tls` in `config.json` installs the classical `ring` ECDHE provider (`crypto_provider(false)`) for both inbound HTTPS and outbound `reqwest` HTTPS connections, and emits an explicit security-downgrade warning because disabling hybrid FIPS 203 ML-KEM-768 removes protection against harvest-now-decrypt-later attacks. See [docs/configuration.md](configuration.md) for details.
