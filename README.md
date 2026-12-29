# ModelWarden Proxy — Community Edition

[![License: FSL-1.1-ALv2](https://img.shields.io/badge/license-FSL--1.1--ALv2-blue.svg)](LICENSE.md)
[![Security CI](https://github.com/modelwarden/modelwarden-ce/actions/workflows/security.yml/badge.svg)](https://github.com/modelwarden/modelwarden-ce/actions/workflows/security.yml)
[![Rust 1.95.0](https://img.shields.io/badge/rust-1.95.0-orange.svg)](modelwarden/Cargo.toml)
[![Docker Hub](https://img.shields.io/badge/docker-modelwarden%2Fmodelwarden-2496ED.svg)](https://hub.docker.com/r/modelwarden/modelwarden)
[![Glama MCP](https://glama.ai/mcp/servers/modelwarden/modelwarden-ce/badges/score.svg)](https://glama.ai/mcp/servers/modelwarden/modelwarden-ce)
[![Portal](https://img.shields.io/badge/portal-modelwarden.ai-0ea5e9.svg)](https://modelwarden.ai)
[![Live Demos](https://img.shields.io/badge/demos-2m_walkthrough-10b981.svg)](https://modelwarden.ai/demos)

**Safe auto-approve and local tool-call inspection for Claude Code, Codex CLI, OpenCode, and MCP.**

ModelWarden (`mw-proxy`) runs locally at `127.0.0.1:3758`, sharing one Rust rule set across any coding agent or MCP server while leaving your normal CLI logins untouched. Routine reads, git checks, and tests pass straight through locally; destructive commands, obfuscated shell, opaque local scripts, and poisoned MCP tools are caught, reviewed by your own local Ollama or API judge, or held for confirmation—working right alongside your Docker containers or VMs.

![Real mw-proxy check terminal capture](docs/assets/mw-proxy-check.png)

> **Live captures:** Watch the [2-minute narrated split-screen walkthrough and 6 real terminal captures at modelwarden.ai/demos](https://modelwarden.ai/demos).

---

## Quick Start

### Option A — Prebuilt Binary or Official Docker Image (fastest)

1. **1-line install / upgrade** (downloads the verified binary for Linux, macOS, or Windows with SHA-256 verification; no account required to download):
   - **macOS / Linux:** `curl -fsSL https://modelwarden.ai/install.sh | sh` ([inspect script](https://modelwarden.ai/install.sh))
   - **Windows PowerShell:** `irm https://modelwarden.ai/install.ps1 | iex` ([inspect script](https://modelwarden.ai/install.ps1))
   - **Headless Community Edition Linux binary:** download from [GitHub Releases](https://github.com/modelwarden/modelwarden-ce/releases) (zero license key required).
2. **Official multi-arch Docker image** (`linux/amd64` + `linux/arm64`, includes the local Web Dashboard; grab a free `mwf_` key at [modelwarden.ai](https://modelwarden.ai)):

```sh
docker pull docker.io/modelwarden/modelwarden:latest
```

Compose, Unraid, TrueNAS, Portainer, and Kubernetes templates live at [modelwarden/modelwarden-docker](https://github.com/modelwarden/modelwarden-docker) and [modelwarden.ai/docs/docker](https://modelwarden.ai/docs/docker).

### Option B — Build Community Edition from Source

Requires **Rust 1.95.0** and a standard C toolchain (pure-Rust TLS, zero OpenSSL headers needed):

```sh
cd modelwarden
cargo build --locked --release -p mw-proxy --bin mw-proxy
# Optional: build the completion-guard stdio extension
cargo build --locked --release -p mw-ext-completion-guard --bin mw-ext-completion-guard
```

Initialize a starter config and test policy locally without running any command:

```sh
./modelwarden/target/release/mw-proxy --init
./modelwarden/target/release/mw-proxy check 'git status'
./modelwarden/target/release/mw-proxy check 'rm -rf ~/.ssh'
./modelwarden/target/release/mw-proxy check 'r\m -r\f /'
```

*(Default config discovery uses `${XDG_CONFIG_HOME:-~/.config}/modelwarden/config.json` on Linux and `~/Library/Application Support/modelwarden/config.json` on macOS, or pass `--config <path>` explicitly. See [`examples/config.example.json`](examples/config.example.json) for an `api_key_ref`-based setup with no literal secrets on disk. Start with `"audit_only": true` if you want to observe what gets flagged before enforcing.)*

---

## Connect Your Coding Agent

Run one CLI or mix several coding agents behind the same `127.0.0.1:3758` rule set. First-party plugins live under `modelwarden/plugins/` and fail closed if the proxy is unreachable:

| Agent | Directory | Setup |
| --- | --- | --- |
| Antigravity | `modelwarden/plugins/agy_plugin/` | [README](modelwarden/plugins/agy_plugin/README.md) |
| Claude Code | `modelwarden/plugins/claude_code_plugin/` | [README](modelwarden/plugins/claude_code_plugin/README.md) |
| OpenAI Codex CLI | `modelwarden/plugins/codex_plugin/` | [README](modelwarden/plugins/codex_plugin/README.md) |
| Hermes Agent | `modelwarden/plugins/hermes_plugin/` | [README](modelwarden/plugins/hermes_plugin/README.md) |
| OpenCode (1 & 2) | `modelwarden/plugins/opencode_plugin/` | [README](modelwarden/plugins/opencode_plugin/README.md) |
| Pi / Pi-Bolt | `modelwarden/plugins/pi_plugin/` | [README](modelwarden/plugins/pi_plugin/README.md) |
| Mistral Vibe | `modelwarden/plugins/vibe_plugin/` | [README](modelwarden/plugins/vibe_plugin/README.md) |
| ZCode | `modelwarden/plugins/zcode_plugin/` | [README](modelwarden/plugins/zcode_plugin/README.md) |

**Using Cursor, Windsurf, Cline, or another harness?**
- **Model proxy (zero code):** Point any OpenAI-, Anthropic-, Gemini-, or Ollama-compatible client at `http://127.0.0.1:3758` (`OPENAI_BASE_URL`, `ANTHROPIC_BASE_URL`, etc.) and `mw-proxy` inspects streamed tool calls automatically.
- **MCP stdio / HTTP wrapper (zero code):** Prefix any local stdio MCP server with `mw-proxy mcp --server <name> -- <server-cmd>` to guard `tools/list` and `tools/call` frames.
- **Custom hook plugin (~90 lines):** Post tool calls to `POST /v1/hooks/tool-call` using the [Host Plugin API (`v1`)](docs/plugin-api.md) and [minimal starter plugin](examples/minimal-host-plugin/).

---

## What It Catches

For a local MCP server that needs no network, [opt into Linux isolation](docs/configuration.md#run-an-offline-mcp-server-in-isolation-on-linux)
to give it a private home and selected read-only files. Ordinary stdio inspects
the MCP conversation while the server retains the OS user's access.

- **Shell & Python AST checks (`mw-core`):** Parses POSIX/Bash pipelines, wrappers (`env`, `sudo`, `timeout`, `xargs`, `rtk`, `tkr`), heredocs, and inline Python without executing them—catching obfuscated commands (`r\m -r\f /`), destructive git/database ops (`git clean -fdx`, `git push --force`, `DROP TABLE`), credential deletions (`rm -rf ~/.ssh`), and covert `AGENTS.md` / `CLAUDE.md` edits.
- **Path-scoped JIT ADR governance (`heuristics.adr_governance`):** Discovers YAML-frontmatter Markdown rules across `docs/chochin/adr/`, `.agents/rules/`, and `.claude/rules/`, attaches concise one-line JIT ADR notices on reads, and pauses unread cold edits once with actionable remediation.
- **Read-only script inspection & pre-`Allow` SHA-256 re-check (`mw-wrapper`):** Opens referenced local scripts read-only inside the workspace before execution for your BYO judge (Ollama or API, with customizable global `judge.system_prompt` and `judge.custom_instructions`, plus configurable local loopback auth via `judge.session_instructions_require_api_key` and `judge.session_instructions_require_api_key_by_client`), and re-hashes judged files right before releasing an `Allow` in case another agent edited them mid-review.
- **MCP Gateway, strict 3-provider schema normalization & lazy discovery (`mw-proxy mcp`):** Blocks sensitive path traversal (`../.aws/credentials`), cloud metadata SSRF (`169.254.169.254`), tool-schema drift (`mw-proxy mcp pins`), and poisoned tool descriptions on `tools/list` and `tools/call`; normalizes tool schemas across OpenAI Strict, Gemini, and Claude, and caps large `tools/list` catalogs into a prefix-cache-safe lazy `[search_tools, call_tool]` surface while evaluating real unwrapped tool names through the full policy pipeline.
- **Verified Tool Supply-Chain (`tool_supply_chain` & `mw-proxy tools`):** Verifies configured CLI wrappers (`tkr`, `rtk`, `ruff`, `ripgrep`) and private local tools by opened-fd SHA-256 against ModelWarden's offline-cached Ed25519-signed capability catalog—catching risky capability deltas across updates with zero hot-path network calls.
- **Per-Route Judge Actions (`route_judge_policies`) & 4-Preset Onboarding (`init --preset battle-tested`):** Override Judge review mode (`flagged_only`, `all_tools`, `skip_judge`), fallback actions, and route-specific instructions per route, and initialize in one step with `recommended`, `battle-tested`, `relaxed`, or `paranoid`.
- **Virtual Context (`virtual_context`), Computer-Use Observation Guards (`computer_use`) & Sentinel Auditor (`completion_guard.sentinel_auditor`):** Wraps silent empty tool results and pages cold bulky outputs to private `0600` session files using prompt-cache break-even math; guards GUI computer-use clicks against stale screenshots and blind uncertain-delivery replays; and audits end-of-turn responses for deceptive test claims or covert security weakening (`#[allow(unsafe_code)]`, disabled TLS verification, bypass tokens).
- **Local approvals, loop protection & kill switch:** Resolve held `Ask` verdicts from a separate terminal (`mw-proxy approvals list`, `approve`, `deny`), break identical retry loops automatically, and halt every agent behind the proxy with one kill-switch file.
- **Pure-Rust hybrid post-quantum TLS:** Runs on `rustls` (`ring` + `fips203`) with **FIPS 203 ML-KEM-768** (`X25519MLKEM768`) enabled by default, zero OpenSSL, and zero RSA key exchange.

![Real mw-proxy mcp blocking path traversal, SSRF, and poisoned tool descriptions](docs/assets/mw-proxy-mcp.png)

### Glama MCP Directory

<a href="https://glama.ai/mcp/servers/modelwarden/modelwarden-ce">
  <img width="380" height="200" src="https://glama.ai/mcp/servers/modelwarden/modelwarden-ce/badge" alt="ModelWarden MCP Gateway MCP server" />
</a>

Browse the [ModelWarden MCP Gateway listing on Glama](https://glama.ai/mcp/servers/modelwarden/modelwarden-ce) to inspect metadata, check its quality score, or explore it with [MCP Inspector](https://glama.ai/mcp/inspector).

---

## Architecture & Benchmarks

```text
  Any Coding Agent (Claude Code, Codex, Hermes, OpenCode, Pi/Pi-Bolt, Vibe, ZCode, Antigravity, Cursor, ...)
        │
        ├── Model API (HTTP / SSE / WebSocket) ──┐
        ├── Host Hook (/v1/hooks/tool-call,      │
        │              /v1/hooks/session-goal,   ├──▶  mw-proxy (127.0.0.1:3758)
        │              /v1/hooks/session-judge-  │         │
        │                instructions,           │         │
        │              /v1/hooks/stop)           │         │
        └── MCP Gateway (stdio / HTTP / SSE) ────┘         ├── 1. Auth, Kill Switch & DLP
                                                           ├── 2. Shell/Python AST & Heuristics (`mw-core`)
                                                           ├── 3. Read-Only File Guard (`mw-wrapper`)
                                                           ├── 4. BYO LLM Judge + Pre-Allow SHA-256 Re-Check
                                                           ├── 5. Local CLI Approvals & Buffered Holds
                                                           ├── 6. Server-Side Extensions (`pre_tool`, `post_tool`, `stop`, `audit_sink`)
                                                           └── 7. Bounded Hash-Chained Evidence & Audit Events
                                                           │
                                                           ▼
                                            Upstream LLM / Local Tools & Local/Remote MCP Servers
```

Reproduce our latency, adversarial, Completion Guard, and 10-agent concurrency benchmarks locally with `python3 benchmarks/reproduce_v040_studies.py` ([`benchmarks/README.md`](benchmarks/README.md)):
- **247 µs p50** deterministic fast path (`192 µs` Tier-1 hard block, `260 µs` MCP rug-pull block, `0` judge calls across 1,000 warmed calls; `96%` fast-path clearance in a 100-step coding session).
- **6,995 calls/sec** across 10 simultaneous agent processes (`0/3,000` errors or drops).

For crate boundaries and internal data flow, see [ARCHITECTURE.md](ARCHITECTURE.md).

---

## Editions at a Glance

| Capability | Community (Source) | Free | Pro | Enterprise |
| --- | :---: | :---: | :---: | :---: |
| Linux, macOS, Windows binaries & multi-arch Docker | Linux x64 | ✓ | ✓ | ✓ |
| AST rules, MCP gateway, 8 host plugins & CLI approvals | ✓ | ✓ | ✓ | ✓ |
| Log & judge-prompt secret redaction + request blocking | ✓ | ✓ | ✓ | ✓ |
| Embedded Web Dashboard & desktop approval cards | — | ✓ | ✓ | ✓ |
| Outbound request-body redaction, PII & tool-result scan | — | — | ✓ | ✓ |
| Multi-slot judge, Replay UI, tracing & rotating logs | — | — | ✓ | ✓ |
| Remote approvals (Slack/push) & Owner Standing Grants | — | — | ✓ | ✓ |
| Multi-proxy HA (`mw-proxy ha`) & cert-pinned peer sync | — | — | ✓ | ✓ |
| Remote `wss://` file wrapper (`mw-wrapper`) | — | — | 1 peer | Multi-peer |
| Managed judge/keys, offline mode, anomaly/SCM & SLA | — | — | — | ✓ |

Full tier comparison, profiles, and pricing: [modelwarden.ai/pricing](https://modelwarden.ai/pricing).

---

## Verification & Documentation

```sh
cd modelwarden
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace -- --test-threads=2
```

- [Frequently Asked Questions (`docs/FAQ.md`)](docs/FAQ.md)
- [Reproducible Benchmarks (`benchmarks/README.md`)](benchmarks/README.md)
- [Configuration Reference (`docs/configuration.md`)](docs/configuration.md) · [Example Config (`examples/config.example.json`)](examples/config.example.json)
- [Wrapper File Inspection & TLS (`docs/wrapper-file-access.md`)](docs/wrapper-file-access.md)
- [Security Framework Coverage (`docs/security-framework-coverage.md`)](docs/security-framework-coverage.md)
- [Host Plugin API (`docs/plugin-api.md`)](docs/plugin-api.md) · [Correlation & Resilience (`docs/plugin-correlation-and-resilience.md`)](docs/plugin-correlation-and-resilience.md) · [Minimal Starter Plugin (`examples/minimal-host-plugin/`)](examples/minimal-host-plugin/)
- [Server-Side Extensions (`docs/extending-modelwarden.md`)](docs/extending-modelwarden.md)

---

## License, Contributions & Security

- **Source License:** Community Edition source code is licensed under Sentry's Functional Source License, Version 1.1, ALv2 Future License ([`LICENSE.md`](LICENSE.md), converting to Apache 2.0 on the second anniversary of each release). See [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md).
- **Official Binaries, Docker Images & Commercial Editions:** Governed by the commercial EULA and terms at [`https://modelwarden.ai/terms`](https://modelwarden.ai/terms).
- **Contributions:** Pull requests require agreeing to the ModelWarden Contributor License Agreement ([`CLA.md`](CLA.md)); see [`CONTRIBUTING.md`](CONTRIBUTING.md).
- **Security Reports:** Report vulnerabilities privately to `security@modelwarden.ai` — see [`SECURITY.md`](SECURITY.md).
