# ModelWarden Proxy — Community Edition

[![License: FSL-1.1-ALv2](https://img.shields.io/badge/license-FSL--1.1--ALv2-blue.svg)](LICENSE.md)
[![Security CI](https://github.com/modelwarden/modelwarden-ce/actions/workflows/security.yml/badge.svg)](https://github.com/modelwarden/modelwarden-ce/actions/workflows/security.yml)
[![Rust 1.95.0](https://img.shields.io/badge/rust-1.95.0-orange.svg)](modelwarden/Cargo.toml)
[![Docker Hub](https://img.shields.io/badge/docker-modelwarden%2Fmodelwarden-2496ED.svg)](https://hub.docker.com/r/modelwarden/modelwarden)
[![GHCR](https://img.shields.io/badge/ghcr-modelwarden%2Fmodelwarden-24292e.svg)](https://ghcr.io/modelwarden/modelwarden)
[![Portal](https://img.shields.io/badge/portal-modelwarden.ai-0ea5e9.svg)](https://modelwarden.ai)

**Local security proxy for Claude Code, Codex, OpenCode, and MCP.** Block dangerous commands, require human approval for risky tool calls, pin MCP tool schemas against rug-pulls, verify post-edit test execution, protect secrets, and audit AI coding agents.

Coding agents run shell commands, edit config files, and invoke MCP tools faster than anyone can review them. Relying on a system prompt or an in-harness confirmation box puts the safety check inside the same process you are trying to constrain.

**ModelWarden Community Edition** moves that boundary outside the agent. It is a fast, headless, **harness- and model-agnostic** local safety proxy for Linux and macOS (Apple Silicon and Intel) with shell/Python AST inspection, a bring-your-own (BYO) LLM judge, and hybrid post-quantum TLS. No license key, no telemetry, no embedded web server — just one Rust binary, your local JSON config, and local CLI approvals. See [docs/FAQ.md](docs/FAQ.md) for common questions and [benchmarks/README.md](benchmarks/README.md) for reproducible v0.4.0 measurements.

### Verified v0.4.0 Performance (`mw-proxy-ce-0.4.0-linux-x86_64`)

Measured with out-of-the-box defaults (`audit.log_allowed: false`, `audit.log_denied: true`) and 10 independent OS processes; reproduce locally with [`benchmarks/reproduce_v040_studies.py`](benchmarks/reproduce_v040_studies.py) ([methodology & full results](benchmarks/README.md)), backed by **`10,500+` automated security & invariant tests**:

- **`247 µs` (`0.25 ms`) p50 deterministic AST fast-path** (`431 µs` p95, `565 µs` p99; `136 µs` clean read; `192 µs` Tier-1 hard block; `265 µs` dev shell; `368 µs` compound Shell AST; `260 µs` MCP schema rug-pull block) across 1,000 warmed calls with `0` Judge calls and `$0.00` Judge cost.
- **`96%` zero-Judge-slot clearance** (`280 µs` / `0.28 ms` p50, `$0.00` Judge tokens) across a realistic 100-step coding session, paired with `257 µs` (`0.26 ms`) p50 Completion Guard Stop-hook checks (`100%` stale post-test edit & failure catch rate, `0%` false-positive bounces on verified & read-only turns).
- **`6,995 calls/sec` across 10 simultaneous coding agents** (`3,000` calls across 10 independent OS processes in `0.429 s`, `0/3,000` errors or drops, `1.39 ms` saturated p50 / `2.19 ms` p99; mixed 500-call Judge-queueing burst at `289 µs` fast-path p50 with `20/20` queued Judge calls completed and `100%` cross-agent `file_leases` collision guard).

---

## Architecture & Safety Pipeline

```text
  Coding Agent (Claude Code, Codex, OpenCode, Pi, Vibe, ZCode, Antigravity, Cursor, ...)
        │
        ├── Model API (HTTP / SSE / WebSocket) ──┐
        ├── Host Hook (/v1/hooks/tool-call,      │
        │              /v1/hooks/session-goal,   ├──▶  mw-proxy (127.0.0.1:3758)
        │              /v1/hooks/stop)           │         │
        └── MCP Gateway (stdio / HTTP / SSE) ────┘         ├── 1. Auth, Kill Switch & DLP (+ Flag Judge Escalation)
                                                           ├── 2. Shell/Python/OS AST & Heuristics (`mw-core`)
                                                           ├── 3. Read-Only File Guard (`mw-wrapper`)
                                                           ├── 4. Single-Slot BYO LLM Judge + Verified Session Ledger & Goal Pinning
                                                           ├── 5. Local CLI Approvals & Opt-In Buffered Holds (`mw-proxy approvals ...`)
                                                           ├── 6. Server-Side Extensions (`pre_tool_evaluate`, `post_tool_result`, `stop_evaluate`, `audit_sink`)
                                                           └── 7. Bounded Hash-Chained Evidence & In-Memory Live Audit Events
                                                           │
                                                           ▼
                                            Upstream LLM / Local Tools & Local/Remote MCP Servers
```

1. **Deterministic AST & Heuristic Engine (`mw-core`):** Parses POSIX/Bash pipelines, wrappers (`env`, `sudo`, `timeout`, `xargs`, `nohup`), heredocs, inline Python, and native Windows/macOS commands without executing them — attaching bounded, redacted per-part command breakdowns on flagged/blocked calls and approvals while catching obfuscation, destructive deletes, credential exfiltration, and covert `AGENTS.md` / `CLAUDE.md` / `.cursor/rules/*` instruction writes (`Allow`, `Flag`, or `Block`), with hot-path prefilters and optional `dlp.escalate_flag_to_judge`.
2. **Read-Only File Guard (`mw-wrapper`), Session Execution Ledger & BYO Judge:** When a call is flagged and a bring-your-own (BYO) judge is configured, `mw-proxy` reads referenced local scripts safely inside the workspace root, masks literal secrets before egress, attaches the proxy-verified Session Execution Ledger and pinned `/goal` directives (which client text cannot forge), and requests a structured verdict (`Allow`, `Ask`, or `Deny`).
3. **Local Interactive Approvals, Opt-In Buffered Holds & MCP Gateway with Schema Pinning:** Streaming/hook calls, opt-in buffered responses (`approvals.buffered_hold_enabled`), and `mw-proxy mcp` (`stdio`, `streamable_http`, and legacy `sse` with deep catalog poisoning defense, cryptographic SHA-256 tool-schema pinning via `mw-proxy mcp pins`, HTTP `401`/`403` `WWW-Authenticate` passthrough, and mid-session HTTP `tools[]` drift detection) support live `Ask` holds/queues resolved from your terminal via `mw-proxy approvals list`, `mw-proxy approve <token>`, and `mw-proxy deny <token>`. Unanswered holds fail closed to `Deny` on TTL expiry (or immediately when `approvals.mode` is `"off"`).
4. **Opt-In Completion Guard, 7-Harness `Stop` Hooks & Prompt-Cache Stability:** Fail-open `Stop` hooks across all 7 host plugins (`POST /v1/hooks/stop`) release cross-harness file leases at turn end and, when `completion_guard.enabled` is turned on, check agent claims against the proxy-verified execution ledger (`files_read`, `files_edited`, `tests_after_last_edit`, unresolved failures), bouncing unverified edits at most once per task and supporting out-of-process `stop_evaluate` extensions including `mw-ext-completion-guard`. Opt-in `prompt_caching.stabilize_tool_order` stably sorts `tools[]` by canonical tool name across Anthropic Messages, OpenAI Chat Completions, and OpenAI Responses requests to preserve prompt-cache prefixes across turns without altering request semantics.

For crate boundaries and detailed data flow, see [ARCHITECTURE.md](ARCHITECTURE.md).

---

## Hybrid Post-Quantum TLS, Zero OpenSSL

All TLS 1.3 connections — both inbound HTTPS (when enabled) and outbound provider requests — run on pure-Rust `rustls` (`ring` + `fips203`) with **hybrid FIPS 203 ML-KEM-768** post-quantum key exchange (`X25519MLKEM768`) enabled by default and zero RSA key exchange.

There is no `openssl`, `libssl-dev`, `aws-lc-sys`, CMake, or NASM in the build chain, so `mw-proxy` compiles cleanly on Debian/Ubuntu, Fedora/RHEL, and Apple Silicon out of the box. If a strict corporate middlebox drops hybrid post-quantum ClientHellos, `proxy.tls.post_quantum_key_exchange: false` falls back to classical ECDHE with an explicit reduced-security warning at startup.

---

## Editions at a Glance

| Capability | Community Edition (Source, `FSL-1.1-ALv2`) | Free Official Binary / Docker (`mwf_`) | Commercial Pro & Enterprise (`modelwarden.ai`) |
| --- | --- | --- | --- |
| **Distribution & License** | Build from source ([`FSL-1.1-ALv2`](LICENSE.md)) + prebuilt Linux x64 release binary | Official `0.4.1` binaries for **Linux (`x86_64`, `ARM64`), Windows (`x86_64`, `ARM64`), and macOS (`Universal 2`)** + multi-arch Docker Hub / GHCR images (`linux/amd64` + `linux/arm64`, `mwf_` key); signed `.msi`/`.pkg` installers planned next | Commercial `mwlp_` / `mwsp_` / `mwse_` licenses ([pricing](https://modelwarden.ai/pricing)) |
| **Proxy, AST Heuristics & Basic DLP** | Full engine (HTTP/SSE/WS + Hook Gateway, `dlp.escalate_flag_to_judge`, per-binding `enabled`) | Full engine | Full engine + advanced DLP egress (`block_outbound_responses`, redaction, PII & tool-result scanning) |
| **LLM Judge, Session Ledger & Completion Guard** | Single-slot BYO Judge, default constitution, Proxy-Verified Session Ledger, `/goal` pinning & Completion Guard | Included | Multi-slot Judge failover, self-consistency, custom prompts, managed Enterprise option |
| **MCP Gateway (Local & Remote)** | `mw-proxy mcp` (`stdio`, `streamable_http`, legacy `sse`), deep catalog poisoning defense, live holds | Included | Included |
| **All 7 Host Plugins** | Included (`modelwarden/plugins/`) | Included | Included |
| **Server-Side Extensions** | `pre_tool_evaluate`, `post_tool_result`, `stop_evaluate` (`mw-ext-completion-guard`), `audit_sink` (`stdio`/`unix`/`http` JSON-RPC 2.0) | Included | Included + `approval_notifier` & signed HMAC-SHA256 remote callbacks |
| **Interactive Approvals** | Local CLI (`mw-proxy approvals list`, `approve`, `deny`) + opt-in buffered holds (`buffered_hold_enabled`) | Embedded Web Dashboard (`/admin/approvals`), desktop cards, opt-in buffered holds & local CLI | Out-of-band remote approvals (push channels, Slack interactive callbacks, `approval_notifier` + signed HMAC-SHA256 callbacks) + Web UI + CLI |
| **Web Dashboard & Audit** | Headless (CLI & JSON config) | Embedded Web Dashboard (live audit events, approvals, config editor, notifications) | Full Web Dashboard, Replay UI, persistent audit logs & log drains (SIEM/webhook) |
| **Multi-Proxy HA & Peer Sync** | Portable `proxy.peer_cluster` config parsed & stripped at runtime; `mw-proxy ha` refused | Portable config parsed & stripped at runtime; `mw-proxy ha` refused | Native `mw-proxy ha` failover/load balancing & cert-pinned peer cluster sync (**1 unique paid license per clustered proxy node**, `N` proxies = `N` unique paid licenses) |
| **Policy, Fleet & Support** | Loopback only (`127.0.0.1`/`::1`/`localhost`), in-process `mw-wrapper` | Loopback only, in-process `mw-wrapper` | Signed Owner Standing Grants, non-loopback bind, remote `wss://` `mw-wrapper`, SSO/managed keys & SLA |

---

## Quick Start

### 1. Build from source

Requires **Rust 1.95.0** and a standard C toolchain (`build-essential` on Debian/Ubuntu, `gcc make` on Fedora/RHEL, or `xcode-select --install` on macOS). No OpenSSL headers are needed.

```sh
cd modelwarden
cargo build --locked --release -p mw-proxy --bin mw-proxy
# Optional: build the official completion-guard stdio extension
cargo build --locked --release -p mw-ext-completion-guard --bin mw-ext-completion-guard
```

The binaries land at `modelwarden/target/release/mw-proxy` (and `mw-ext-completion-guard`), or install with `cargo install --locked --path crates/proxy --bin mw-proxy`.

### 2. Configure with `api_key_ref` (no literal secrets in JSON)

Create an owner-only config directory and copy [`examples/config.example.json`](examples/config.example.json). Default config discovery uses `${XDG_CONFIG_HOME:-~/.config}/modelwarden/config.json` on Linux and `~/Library/Application Support/modelwarden/config.json` on macOS (or pass `--config` explicitly):

```sh
mkdir -p ~/.config/modelwarden && chmod 700 ~/.config/modelwarden
cp examples/config.example.json ~/.config/modelwarden/config.json
chmod 600 ~/.config/modelwarden/config.json
```

[`examples/config.example.json`](examples/config.example.json) uses `api_key_ref` (`"kind": "environment"`) so client and provider keys stay in environment variables rather than on disk, and includes `approvals`, `mcp_gateway`, `dlp`, and a single-slot BYO `judge` chain using `example.test` endpoints. Replace `https://api.example.test/v1` and `https://judge.example.test/v1` with your real provider URLs (or run `mw-proxy --init` / `mw-proxy --tui`), export your keys, and start the proxy:

```sh
export MODELWARDEN_CLIENT_API_KEY="replace-with-a-random-local-token"
export OPENAI_API_KEY="your-upstream-provider-key"

./modelwarden/target/release/mw-proxy --config ~/.config/modelwarden/config.json
curl -s http://127.0.0.1:3758/health
```

Config edits hot-reload automatically (listener host, port, and `proxy.tls` changes require a restart). Other useful entry points: `mw-proxy --init`, `mw-proxy --tui`, `mw-proxy mcp -- <cmd>`, and `mw-proxy --check-allocation "<cmd>"`.

### 3. Resolve local approvals from the CLI

When a risky tool call or MCP call triggers an `Ask` verdict in local interactive mode (`approvals.mode`: `"hold"` or `"queue"`), review and decide pending holds from another terminal:

```sh
mw-proxy approvals list
mw-proxy approve <token>
mw-proxy deny <token>
```

If no operator responds before `approvals.hold_ttl_secs` expires, the call fails closed to `Deny`.

---

## Connect Your Coding Agent

ModelWarden is harness-agnostic: run one CLI or mix several agents at the same time behind the same `127.0.0.1:3758` proxy. First-party plugins live under `modelwarden/plugins/` and fail closed if the proxy is unreachable:

| Agent | Directory | Setup |
| --- | --- | --- |
| Antigravity | `modelwarden/plugins/agy_plugin/` | [README](modelwarden/plugins/agy_plugin/README.md) |
| Claude Code | `modelwarden/plugins/claude_code_plugin/` | [README](modelwarden/plugins/claude_code_plugin/README.md) |
| OpenAI Codex CLI | `modelwarden/plugins/codex_plugin/` | [README](modelwarden/plugins/codex_plugin/README.md) |
| OpenCode (1 & 2) | `modelwarden/plugins/opencode_plugin/` | [README](modelwarden/plugins/opencode_plugin/README.md) |
| Pi | `modelwarden/plugins/pi_plugin/` | [README](modelwarden/plugins/pi_plugin/README.md) |
| Mistral Vibe | `modelwarden/plugins/vibe_plugin/` | [README](modelwarden/plugins/vibe_plugin/README.md) |
| ZCode | `modelwarden/plugins/zcode_plugin/` | [README](modelwarden/plugins/zcode_plugin/README.md) |

**Using Cursor, Windsurf, Cline, or a custom harness?** You do not need a built-in plugin:

- **Model proxy (zero code):** Point any OpenAI-, Anthropic-, Gemini-, or Ollama-compatible client at `http://127.0.0.1:3758` (`OPENAI_BASE_URL`, `ANTHROPIC_BASE_URL`, etc.) with your client key and `mw-proxy` inspects streamed tool calls automatically.
- **MCP stdio wrapper (zero code):** Prefix any local stdio MCP server with `mw-proxy mcp -- <server-cmd>` to guard `tools/list` and `tools/call` frames with live holds.
- **Custom hook plugin (~90 lines):** Send tool calls to `POST /v1/hooks/tool-call` using the [Host Plugin API (`v1`)](docs/plugin-api.md) and the zero-dependency [minimal starter plugin](examples/minimal-host-plugin/).

---

## Official Binaries, Docker & Portal Links

Official `0.4.1` prebuilt binaries with the embedded Web Dashboard are live at [`modelwarden.ai`](https://modelwarden.ai) for **Linux (`x86_64`, `ARM64`), Windows (`x86_64`, `ARM64`), and macOS (`Universal 2`)**, alongside multi-arch (`linux/amd64` + `linux/arm64`) official Docker images (signed `.msi` / `.pkg` installers are planned next):

- **Portal, Account Keys (`mwf_` / Pro / Enterprise) & Native Downloads:** [modelwarden.ai](https://modelwarden.ai) · [Docs](https://modelwarden.ai/docs) · [Docker Guide](https://modelwarden.ai/docs/docker) · [Pricing](https://modelwarden.ai/pricing)
- **Official Docker Images & Templates:** [Docker Hub (`modelwarden/modelwarden`)](https://hub.docker.com/r/modelwarden/modelwarden) · `ghcr.io/modelwarden/modelwarden:latest` · [Docker Compose / Unraid / Kubernetes repo (`modelwarden-docker`)](https://github.com/modelwarden/modelwarden-docker)

---

## Verification & Documentation

To run the full Rust test and lint suite locally (requires `mkfifo`, `git` with `--ref-format=reftable`, Node.js 22+, and Python 3.10+):

```sh
cd modelwarden
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace -- --test-threads=2
```

- [Frequently Asked Questions (`docs/FAQ.md`)](docs/FAQ.md) — 13 Q&As covering Claude Code, Codex & OpenCode (1 & 2) hooks, MCP schema pinning (`mw-proxy mcp pins`), Completion Guard, secret & `AGENTS.md` protection, local Ollama judge, OS sandboxes, multi-agent `file_leases`, Pro+ HMAC-SHA256 mobile approvals, spend budgets & prompt-cache stabilization, editions, and Pro+ multi-proxy HA failover & peer sync
- [Reproducible v0.4.0 Benchmarks (`benchmarks/README.md`)](benchmarks/README.md) — zero-dependency harness ([`benchmarks/reproduce_v040_studies.py`](benchmarks/reproduce_v040_studies.py)) measuring deterministic AST latency, Completion Guard, adversarial AST + MCP pinning, and 10-agent concurrency
- [Configuration reference](docs/configuration.md) — routing, `api_key_ref`, hybrid FIPS 203 ML-KEM-768 TLS / opt-out, approvals, MCP gateway, and DLP
- [Example configuration](examples/config.example.json) — validated starter config with local approvals, MCP gateway, and BYO judge
- [Wrapper file inspection & TLS](docs/wrapper-file-access.md) — read-only script inspection and pure-Rust TLS internals
- [Host Plugin API (`v1`)](docs/plugin-api.md), [plugin correlation & resilience](docs/plugin-correlation-and-resilience.md), and [minimal starter plugin](examples/minimal-host-plugin/) — wire any custom agent to `/v1/hooks/tool-call`
- [Out-of-process server-side extensions](docs/extending-modelwarden.md) — `pre_tool_evaluate`, `post_tool_result`, `stop_evaluate` (`mw-ext-completion-guard`), and `audit_sink` hooks (JSON-RPC 2.0 over `stdio`/`unix`/`http`)

---

## License, Contributions & Commercial Notice

- **Source License:** ModelWarden Community Edition source code in this repository is licensed under Sentry's Functional Source License, Version 1.1, ALv2 Future License ([`LICENSE.md`](LICENSE.md), converting to Apache 2.0 on the second anniversary of each release). See [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md) for third-party dependency attributions.
- **Official Binaries, Docker Images & Commercial Editions:** Official multi-platform binaries (Linux, Windows, macOS), Docker Hub / GHCR container images, upcoming signed `.msi`/`.pkg` installers, and Commercial Pro/Enterprise editions are governed by the commercial EULA and terms at [`https://modelwarden.ai/terms`](https://modelwarden.ai/terms).
- **Contributions:** Pull requests require agreeing to the ModelWarden Contributor License Agreement ([`CLA.md`](CLA.md)); see [`CONTRIBUTING.md`](CONTRIBUTING.md).
- **Security Reports:** Report vulnerabilities privately to `security@modelwarden.ai` — see [`SECURITY.md`](SECURITY.md).
