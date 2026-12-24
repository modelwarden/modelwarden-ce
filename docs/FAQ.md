# ModelWarden Community Edition — Frequently Asked Questions

Answers to common questions about running ModelWarden Community Edition (`mw-proxy`) with Claude Code, Codex CLI, OpenCode, MCP servers, and local judges.

---

## 1. How do I stop Claude Code from running dangerous commands while keeping my Claude subscription?

Use the first-party **Claude Code hook plugin** (`modelwarden/plugins/claude_code_plugin/`). Instead of changing your Anthropic billing or switching away from your Claude Pro/Max subscription, the plugin hooks directly into Claude Code's `PreToolUse`, `PostToolUse`, `UserPromptSubmit`, `SessionStart`, and `Stop` lifecycle events and sends each proposed tool call to your local `mw-proxy` (`http://127.0.0.1:3758/v1/hooks/tool-call`).

- **Your Claude subscription stays untouched:** Claude Code continues authenticating directly with Anthropic.
- **Deterministic blocking outside the agent:** Every shell command, file write, edit, and MCP tool call is parsed with `mw-core`'s shell/Python AST engine before Claude Code executes it. Destructive deletes, obfuscated pipes, credential reads, and agent-tampering attempts are blocked immediately (`Block`) or escalated to a BYO judge (`Flag`) and local CLI approval (`mw-proxy approvals list`, `mw-proxy approve <token>`).
- **Fail-closed by default:** If `mw-proxy` is stopped or unreachable, `PreToolUse` denies tool execution rather than silently falling back. See [`modelwarden/plugins/claude_code_plugin/README.md`](../modelwarden/plugins/claude_code_plugin/README.md) for installation steps.

---

## 2. How do I protect Codex CLI without switching providers?

Use the first-party **Codex CLI plugin** (`modelwarden/plugins/codex_plugin/`) in **hooks mode**. Codex stays signed in to your existing ChatGPT/OpenAI account or API provider while `modelwarden_hook.py` evaluates every tool call via `POST /v1/hooks/tool-call`, reports outcomes via `/v1/hooks/tool-outcome`, and runs the fail-open `Stop` hook via `/v1/hooks/stop`.

- You keep your existing Codex model backend and authentication.
- Codex's native `PreToolUse` hook enforces ModelWarden's `Block` and local approval decisions (`mw-proxy approvals`), while clean `Allow` decisions stay silent so Codex's own approval policy continues working normally.
- If you prefer HTTP routing instead of (or alongside) hooks mode, you can also point `OPENAI_BASE_URL` at `http://127.0.0.1:3758/v1`. See [`modelwarden/plugins/codex_plugin/README.md`](../modelwarden/plugins/codex_plugin/README.md).

---

## 3. How do I secure an MCP server, require human approval, and block tool-schema rug-pulls?

Wrap any local stdio or remote (`streamable_http` / legacy `sse`) MCP server with `mw-proxy mcp`:

```sh
mw-proxy mcp --server filesystem -- npx -y @modelcontextprotocol/server-filesystem /path/to/workspace
```

Every `tools/list`, `resources/list`, `prompts/list`, and `tools/call` JSON-RPC frame passes through `mw-proxy`:

- **Static poisoning & denylist defense:** `tools_deny` patterns and prompt-injection scanners inspect tool descriptions, annotations, and input schemas before any tool reaches the model or gets pinned. Poisoned or denied tools are quarantined and never auto-pinned.
- **Cryptographic tool-schema pinning (rug-pull protection):** Enabled by default (`mcp_gateway.schema_pinning.enabled = true`), ModelWarden computes a canonical sorted-key SHA-256 digest over each tool's `{ name, description, inputSchema, outputSchema, annotations }` surface and stores pins in `<config_dir>/mcp-tool-pins.json` (`0600`, symlink-safe fail-closed lockfile).
  - In `tofu` mode (default), the first clean observation is pinned; if a server later alters a description, flips `readOnlyHint`, sneaks in invisible Unicode characters, or adds a new parameter, ModelWarden blocks `tools/call` (`on_drift: "block"`, or `"ask"` / `"warn"`) and records the structural diff.
  - In `strict_lockfile` mode, only pre-approved digests in `mcp-tool-pins.json` are admitted.
  - Review and manage pins from the CLI:
    ```sh
    mw-proxy mcp pins list
    mw-proxy mcp pins approve <server> <tool>
    mw-proxy mcp pins approve <server> --all
    mw-proxy mcp pins reset <server> <tool>
    ```
- **Human approvals:** Set `approvals.mode` to `"hold"` or `"queue"` in `config.json` (and run the `mw-proxy` daemon) so risky `tools/call` invocations or drifted schemas pause for your explicit decision via `mw-proxy approvals list`, `mw-proxy approve <token>`, and `mw-proxy deny <token>`.
- **Remote OAuth compatibility:** Remote MCP servers returning HTTP `401` or `403` with `WWW-Authenticate` challenge headers have those status codes and headers preserved transparently instead of being flattened into opaque errors.

---

## 4. How does Completion Guard verify that an agent actually ran tests after its last edit?

ModelWarden maintains a **proxy-verified Session Execution Ledger** in memory as tool calls execute. It tracks which files were read or edited, which test commands actually ran, and whether any test run happened *after* the most recent edit (`tests_after_last_edit`). Client prompt text cannot forge these counters.

When you enable `completion_guard.enabled = true` in `config.json`:

1. At the end of a turn, all 7 host plugins invoke the fail-open `Stop` hook (`POST /v1/hooks/stop`) with the session ID and a bounded (`<= 16 KiB` UTF-8) excerpt of the agent's final response.
2. ModelWarden compares the agent's final claims (for example, *"all tests pass"*) against the session ledger. If files were edited after the last test run — or unresolved tool failures remain — ModelWarden returns a single **bounce** challenge asking the agent to run verification or disclose what was not tested.
3. **Hard anti-loop guarantee:** Each task is bounced at most once (`stop_hook_active` on the plugin side and a hard 1-bounce cap on the proxy side), and every transport or timeout error fails open so a broken hook never traps your session. Subagent stops (`agent_id` set) are isolated and never consume the parent's bounce budget or release parent file leases.
4. Even when `completion_guard.enabled` is `false`, `POST /v1/hooks/stop` (and clean non-tool final HTTP turns) still release any active cross-harness `file_leases` held by that session. For pure-HTTP clients without host plugins, setting `completion_guard.emit_proxy_turn_receipts = true` emits redacted `ProofOfWorkReceipt` audit events on completed turns without modifying response bytes.

---

## 5. How do I prevent agents from leaking `.env` secrets and API keys or silently modifying `AGENTS.md` / `CLAUDE.md`?

ModelWarden layers three defenses automatically:

1. **Credential-read heuristics & DLP:** Built-in heuristics block or flag shell commands and file reads targeting sensitive credential locations (`.env`, `.ssh`, AWS/GCP/Kubernetes credentials, token stores), and the DLP engine (`dlp.enabled = true`) scans outbound model requests and MCP tool arguments for API keys, private keys, and high-entropy tokens (`block` or `flag`, with optional `dlp.escalate_flag_to_judge`). All audit events, command breakdowns, and receipts are redacted before persistence or display.
2. **Self-protection boundary:** ModelWarden's own config, client keys, peer secrets, audit signing keys, and `mcp-tool-pins.json` lockfile are registered as protected files so agents cannot read, alter, or delete them.
3. **Agent instruction worm-persistence guard (`agent_instruction_write`):** Any file write, edit, patch (`apply_patch` / unified diff), move, delete, or shell redirection targeting `AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `.cursorrules`, `.cursor/rules/*`, `.windsurfrules`, or `.github/copilot-instructions.md` is automatically **flagged** (`HeuristicVerdict::Flag`) for Judge or operator review. Read-only access (`read_file`, `cat`, `grep`) is never flagged, so normal repository reading and explicit user-requested edits continue smoothly while prompt-injected persistence attempts are caught.

---

## 6. Can I use a local Ollama model as the LLM judge?

Yes. Community Edition includes a single-slot **bring-your-own (BYO) LLM judge** that works with local Ollama endpoints (as well as any OpenAI- or Anthropic-compatible provider).

Point `judge.provider_chain` in `config.json` at Ollama's OpenAI-compatible chat-completions endpoint (`http://127.0.0.1:11434/v1/chat/completions`), raise `judge.timeout_ms` for local inference, and set `"heuristics_only": false`:

```json
{
  "heuristics_only": false,
  "judge": {
    "review_policy": "flagged_only",
    "timeout_ms": 30000,
    "provider_chain": [
      {
        "endpoint": "http://127.0.0.1:11434/v1/chat/completions",
        "model": "qwen2.5-coder:7b",
        "api_key": "",
        "enabled": true
      }
    ]
  }
}
```

- Only calls that heuristics actually `Flag` are sent to the judge — clean `Allow` and hard `Block` calls complete locally in microseconds with zero judge latency.
- You can inspect or replace the built-in judge constitution globally via `judge.system_prompt` (max 65,536 chars; `### OUTPUT CONTRACT` is always attached automatically) or append project rules via `judge.custom_instructions`. For local loopback `/v1/hooks/session-judge-instructions` and `/v1/hooks/session-goal` calls, API-key enforcement defaults to on (`judge.session_instructions_require_api_key: true`) and can be tuned globally or per harness via `judge.session_instructions_require_api_key_by_client` (see [`docs/configuration.md`](configuration.md)).
- `mw-wrapper` reads referenced local scripts safely inside the workspace root and redacts literal secrets before sending context to the judge.
- Note that smaller local models vary in structured-JSON reliability; test your chosen model with `mw-proxy --validate-config` and sample flagged commands to verify verdict quality and latency.

---

## 7. Do I still need a container/VM sandbox if I use ModelWarden?

Use a sandbox for the agent itself. For an offline Linux MCP server, you can
also select [isolated stdio](configuration.md#run-an-offline-mcp-server-in-isolation-on-linux)
to limit which files the server sees and block direct network access.
Ordinary stdio keeps the current OS user's access.

- **ModelWarden is a Layer-7 semantic policy proxy:** It understands tool calls, shell/Python ASTs, MCP tool schemas, secret patterns, conversation intent (via the LLM judge), and human approvals *before* a command runs — including actions that a container cannot distinguish, such as `git push --force`, deleting files inside a mounted project repo, exfiltrating mounted credentials over allowed HTTPS, or running a rug-pulled MCP tool.
- **An OS container, VM, or microVM is a Layer-3/kernel isolation boundary:** It enforces hard filesystem, network, PID, and privilege limits *after* a process starts — protecting the host if an allowed build script, compiler, or third-party dependency turns out to be malicious.

Best practice for high-autonomy coding agents is **defense in depth**: run the agent inside an OS sandbox/container for blast-radius containment and route its tool calls, model traffic, and MCP servers through ModelWarden for semantic inspection, secret protection, schema pinning, and human approvals.

---

## 8. What is the difference between Community Edition (`modelwarden-ce`), Free, and Professional?

| Aspect | Community Edition (`modelwarden-ce`) | Free Official Binary / Docker (`mwf_`) | Commercial Pro & Enterprise (`modelwarden.ai`) |
| --- | --- | --- | --- |
| **Source & License** | Source-available under [`FSL-1.1-ALv2`](../LICENSE.md) (converts to Apache 2.0 24 months after each release); build from source or use CE release binaries | Official prebuilt multi-platform binaries (Linux, Windows, macOS) & Docker images under commercial EULA (`mwf_` key) | Commercial `mwlp_` / `mwsp_` / `mwse_` licenses ([pricing](https://modelwarden.ai/pricing)) |
| **Telemetry / Phone-Home** | **Zero telemetry, zero phone-home, no license key required** | License activation & heartbeat via `modelwarden.ai` | License activation & heartbeat (plus air-gapped offline Enterprise options) |
| **Interface** | **Headless** — JSON config, CLI (`mw-proxy approvals`, `mw-proxy mcp pins`, `mw-proxy --tui`), and hash-chained `audit_chain_evidence.jsonl` + in-memory audit events / `audit_sink` extension (persistent daily JSONL audit history is Pro+) | Embedded Web Dashboard (live audit UI, approvals UI, config editor, notifications) + CLI | Full Web Dashboard, Session Replay UI, persistent audit & SIEM log drains, remote Slack/push approvals |
| **Core Security Engine** | Full AST heuristics, `agent_instruction_write` guard, MCP Gateway + SHA-256 schema pinning, Completion Guard, basic DLP, single-slot BYO Judge, all 7 host plugins, loopback-only listener | Same core engine + embedded Web Dashboard (loopback-only listener) | Multi-slot Judge failover & self-consistency, advanced DLP egress redaction/PII/tool-result scanning, multi-provider priority routing, non-loopback bind, remote `wss://` wrapper, Standing Grants & SLA |
| **Multi-Proxy HA & Peer Sync** | Portable `proxy.peer_cluster` config parsed & stripped at runtime (`mw-proxy ha` refused) | Portable config parsed & stripped at runtime (`mw-proxy ha` refused) | Native `mw-proxy ha` failover/load balancing & cert-pinned peer cluster sync (**1 unique paid license per clustered proxy node**, `N` proxies = `N` unique paid licenses) |

---

## 9. How do multi-proxy HA failover (`mw-proxy ha`) and 2-click cert-pinned peer pairing work?

Multi-proxy HA failover, load balancing (`mw-proxy ha`), and cert-pinned peer cluster sync (`proxy.peer_cluster`) are **commercial Professional & Enterprise capabilities** licensed strictly **1-to-1 per clustered proxy node** (**`N` clustered proxies = `N` unique paid Professional or Enterprise licenses**; see [pricing](https://modelwarden.ai/pricing)):

1. **Multi-proxy HA ingress (`mw-proxy ha`, Pro & Enterprise):** Run a lightweight local ingress (`mw-proxy ha serve --config ha.json`) in front of two or more paid `mw-proxy` instances. It performs active `/health` probes, verifies each peer's commercial eligibility, runs priority-based automatic failover and failback, and performs session-sticky load balancing across equal-priority proxies.
2. **Cert-pinned peer cluster coordination (Pro & Enterprise):** Licensed proxies in a peer group replicate runtime session state (file leases, session goals/modes, queued approval pre-grants, and configurable portable config bundles) over mutually authenticated HTTPS with **SHA-256 TLS certificate pinning** (`pinned_cert_sha256`) and HMAC-authenticated peer sync (`peer-cluster.secret`).
3. **2-step mutual pairing (Pro & Enterprise):** Generate a short-lived pairing code on one licensed proxy (containing its URL, node ID, and TLS certificate SHA-256 fingerprint) and apply it on the peer. Both nodes verify the pinned certificate fingerprint, exchange reciprocal peer entries (using the OS hostname by default), track inbound peer status, converge configuration safely across 2- or 3-node meshes, and cleanly remove each other on mutual unpair.
4. **Community Edition (`modelwarden-ce`) behavior:** Community Edition parses portable `config.json` files containing `proxy.peer_cluster` blocks cleanly (never failing schema validation), strips runtime peer clustering (`enabled: false`, empty `peers`, `sync_topology: "off"`, `auto_publish_client_discovery: false`), returns `403 license_required_for_peer_cluster` on all `/v1/peers/*` endpoints, advertises `"cluster_eligible": false` on `GET /health`, and refuses `mw-proxy ha` so unlicensed CE nodes cannot join commercial HA or load-balanced pools. Single-node Community Edition still handles 10+ simultaneous local coding agents on one `mw-proxy` instance (see Q&A #11).

---

## 10. How do I secure OpenCode (1 & 2) with ModelWarden?

Install the single first-party plugin file (`modelwarden/plugins/opencode_plugin/modelwarden-opencode.js`) into OpenCode's global plugin directory:

```sh
mkdir -p ~/.config/opencode/plugins
cp modelwarden/plugins/opencode_plugin/modelwarden-opencode.js \
   ~/.config/opencode/plugins/modelwarden-opencode.js
```

- **Works in both OpenCode 1 and OpenCode 2:** Keep the `.js` extension (OpenCode 2 silently ignores older `.mjs` files without warning; if upgrading from `.mjs`, remove the old `plugin` entry from `opencode.json` and delete the `.mjs` file).
- **Guards every provider before execution:** Every external tool call — including OpenCode 2's renamed tools (`shell`, `subagent`) and Code Mode (`execute` JavaScript plus each nested tool call it makes) — is checked via `POST /v1/hooks/tool-call` before running, fail-closed by default, while keeping non-ModelWarden model connections direct.
- **Model picker, session modes & subagent propagation:** The plugin also exposes `modelwarden/<route>` routes in OpenCode's model picker, marks child shells with `MODELWARDEN_LAUNCHED_BY=opencode`, supports `/modelwarden-status`, `/modelwarden-audit`, `/modelwarden-heuristics-only`, `/modelwarden-offline` (verified locally against an Ed25519-signed session-mode ledger), and `/modelwarden-on`, and invokes `POST /v1/hooks/stop` at turn end.
- **OpenCode 2 notices & held approvals:** OpenCode 2 prints plugin notices as log lines (`opencode --print-logs`). Resolve held calls via `mw-proxy approvals list`, `mw-proxy approve <token>`, and `mw-proxy deny <token>` (or `/admin/approvals` on the official binary). See [`modelwarden/plugins/opencode_plugin/README.md`](../modelwarden/plugins/opencode_plugin/README.md).

---

## 11. How do I enforce one policy and prevent file-edit collisions (`file_leases`) across multiple coding agents?

Point every local agent harness (Claude Code, Codex CLI, OpenCode, Pi, Mistral Vibe, ZCode, Antigravity, MCP servers, or custom HTTP/hook clients) at the same local `mw-proxy` listener (`http://127.0.0.1:3758`).

- **One policy engine & signed audit trail:** Every harness shares the same deterministic AST heuristics, MCP schema pin lockfile, BYO Judge chain, and redacted SHA-256 + Ed25519 hash-chained audit stream (`audit_chain_evidence.jsonl`), with bounded per-part Shell AST hazard breakdowns (`heuristics.ast_breakdown.enabled = true`).
- **Cross-agent `file_leases` collision guard:** ModelWarden tracks active file editors across sessions (`x-modelwarden-session` or hook `session_id`) so parallel agents do not silently clobber the same file. Set `file_leases.mode` in `config.json` to `"warn"` (default; attaches `x-modelwarden-file-lease-warning`), `"ask"`, or `"deny"`, with `file_leases.ttl_secs` (default `120`, range `1..=86400`). Calling `POST /v1/hooks/stop` (or completing a clean non-tool HTTP turn) releases active leases held by that session automatically.
- **Verified multi-agent throughput:** In the reproducible benchmark ([`benchmarks/README.md`](../benchmarks/README.md)), **10 simultaneous coding agents** running as 10 independent OS processes executed **3,000 calls at 6,995 calls/sec** (`0.429 s` wall time) with **0/3,000 errors or drops** (`1.39 ms` p50 / `2.19 ms` p99 saturated), while a mixed 500-call burst with concurrent Judge queueing completed with **0/500 drops**, **`289 µs` (`0.29 ms`) fast-path p50**, **20/20 queued Judge calls completed**, and **100%** cross-agent `file_leases` write-collision blocking with clean post-stop lease release (backed by `10,500+` automated security & invariant tests).

---

## 12. How do out-of-band mobile and chat approvals (`approval_notifier` HMAC-SHA256 callbacks) work?

- **All editions (including Community Edition & Free):** Risky `Ask` calls hold fail-closed for local human confirmation via `mw-proxy approvals list`, `mw-proxy approve <token>`, and `mw-proxy deny <token>` (and the embedded `/admin/approvals` Web UI + desktop notifications in official Free binaries/Docker). Unanswered holds expire fail-closed to `Deny` after `approvals.hold_ttl_secs`.
- **Professional & Enterprise out-of-band remote approvals:** Pro and Enterprise add built-in push/Slack channels plus the out-of-process **`approval_notifier`** extension hook (`stdio`, `unix`, or `http` JSON-RPC 2.0) to bridge Slack, Microsoft Teams, Telegram, push services, email, or custom mobile approval apps.
  - Every outgoing `approval_notifier` card is double-redacted in Rust core before IPC (never leaking raw provider keys, auth stores, or literal secrets).
  - Bridges submit decisions back to `POST /v1/extensions/approvals/{token}/decision` (and may pull pending state from `GET /v1/extensions/approvals/snapshot`) authenticated with `X-MW-Extension`, `X-MW-Timestamp` (`±300s` clock-skew window), and constant-time `X-MW-Signature: sha256=HMAC-SHA256(callback_secret, "{METHOD}\n{PATH}\n{TIMESTAMP}\n" || body)` guarded by an `O(1)` bounded replay cache.
  - Community Edition parses portable configs containing `approval_notifier` entries cleanly and strips them at runtime, falling back to local CLI approvals. See [`docs/extending-modelwarden.md`](extending-modelwarden.md).

---

## 13. How do token spend budgets, prompt-cache `stabilize_tool_order`, and prefix-break attribution work?

ModelWarden combines deterministic prompt-cache hygiene with digest-only break diagnostics and scoped spending controls:

- **Prevent `ToolsReordered` cache misses (all editions):** Many coding harnesses emit `tools[]` in unstable order across turns, silently invalidating upstream prompt caches. Enable `"prompt_caching": { "stabilize_tool_order": true }` in `config.json` to stably sort `tools[]` by canonical tool name across Anthropic Messages, OpenAI Chat Completions, and OpenAI Responses requests before cache breakpoint placement — without altering request semantics.
- **Privacy-preserving prefix-break attribution (`prompt_caching.track_prefix_breaks: true`, default on):** Tracks bounded per-session fingerprints using strictly 32-byte SHA-256 digests (**zero raw prompts or tool schemas retained**) and attributes invalidations across 7 causes (`ToolsReordered`, `ToolsSchemaMutated`, `SystemPromptMutated`, `HistoryCompactedOrRewritten`, `ProviderOrModelFailover`, `CacheTtlExpired`, and `ProxyPreambleInjected`) surfaced on `/admin/usage`.
- **Per-response cost headers & historical pricing:** Set `proxy.expose_cost_headers: true` to attach `X-ModelWarden-Estimated-Cost-Usd` (6 decimal places) to buffered and SSE responses, and optionally set `pricing.models[].effective_from` for timestamp-accurate historical cost calculation.
- **Scoped spending budgets (Professional & Enterprise):** Configure `budgets.enabled`, `daily_limit`, `monthly_limit`, `per_session_limit`, `per_route_daily_limits`, `per_provider_daily_limits`, `per_model_daily_limits`, `warn_percent` (default `80`), `include_judge_spend` (default `true`), and `enforce_hard_limit` to warn or hard-stop runaway agent spend on `/admin/usage` (which also displays Agent vs. Judge cost split and cache savings). Community Edition parses portable `budgets` blocks cleanly and strips budget enforcement at runtime.
