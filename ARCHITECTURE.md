# ModelWarden Community Edition — Architecture Guide

This document walks a security auditor or contributor through the full runtime request and tool-call evaluation lifecycle of **ModelWarden Proxy (Community Edition)**.

## Workspace Layout

```text
modelwarden/
├── crates/
│   ├── core/       # `mw-core`: config, command AST/facts, heuristics, DLP, redaction, judge parsing, audit chain, kill switch
│   ├── wrapper/    # `mw-wrapper`: read-only file inspection & workspace boundary enforcement
│   └── proxy/      # `mw-proxy`: Axum HTTP/SSE/WebSocket proxy, hook gateway, MCP stdio gateway, judge runner, config watcher
└── plugins/        # Host integrations for 7 AI coding CLIs (Node.js / Python / TypeScript)
    ├── agy_plugin/
    ├── claude_code_plugin/
    ├── codex_plugin/
    ├── opencode_plugin/
    ├── pi_plugin/
    ├── vibe_plugin/
    └── zcode_plugin/
```

## End-to-End Safety Pipeline

Every tool call — whether intercepted in-band from an LLM response stream, submitted by a host CLI hook, or proxied over MCP stdio — converges on the same evaluation pipeline in `mw-proxy` and `mw-core`.

```text
                    ┌──────────────────────────────────────────┐
                    │               Entry Points               │
                    ├──────────────┬──────────────┬────────────┤
                    │ HTTP/SSE/WS  │ Hook Gateway │ MCP Stdio  │
                    │  LLM Proxy   │ /v1/hooks/*  │ mw-proxy   │
                    │  (server.rs) │ (hook_gw)    │   mcp      │
                    └──────┬───────┴──────┬───────┴─────┬──────┘
                           │              │             │
                           ▼              ▼             ▼
                    ┌──────────────────────────────────────────┐
                    │   Admission & Pre-Flight Controls        │
                    │ • Loopback listener & client auth        │
                    │ • Kill switch check (pre- & post-judge)  │
                    │ • Request-side DLP scan & redaction      │
                    │ • Session mode & circuit breaker checks  │
                    └─────────────────────┬────────────────────┘
                                          │
                                          ▼
                    ┌──────────────────────────────────────────┐
                    │   Command AST, Facts & Heuristic Engine  │
                    │ • Shell & Python AST parsing (`mw-core`) │
                    │ • Wrapper stripping & dialect resolution │
                    │ • Deterministic Allow / Flag / Block     │
                    └─────────────────────┬────────────────────┘
                                          │ (when flagged & judge enabled)
                                          ▼
                    ┌──────────────────────────────────────────┐
                    │  Wrapper File Inspection & Judge Context │
                    │ • Workspace-rooted `JudgeFileGuard`      │
                    │ • Script hydration & binary facts        │
                    │ • Secret masking (`judge_mask.rs`)       │
                    │ • Single-slot BYO Judge LLM call         │
                    └─────────────────────┬────────────────────┘
                                          │
                                          ▼
                    ┌──────────────────────────────────────────┐
                    │  Arbitration, Local Approvals &          │
                    │  Redacted Hash-Chained Audit Logging     │
                    │ • Default constitution & fixed thresholds│
                    │ • Local CLI approvals (`mw-proxy approve`)│
                    │ • Expiry/`off` `Ask` -> `Deny` fail-closed│
                    │ • Post-judge kill-switch veto            │
                    │ • Redacted Ed25519/SHA-256 audit chain   │
                    └──────────────────────────────────────────┘
```

---

## 1. Entry Points

### HTTP / SSE / WebSocket Proxy (`crates/proxy/src/server.rs`, `handlers/`)
`mw-proxy` exposes loopback-only provider endpoints compatible with major LLM APIs:
- **OpenAI Chat Completions & Responses API** (`POST /v1/chat/completions`, `POST /v1/responses`, plus WebSocket Responses bridging)
- **Anthropic Messages API** (`POST /v1/messages`)
- **Google Gemini Native API** (`POST /v1beta/models/*`)
- **Local / OpenAI-compatible runtimes** (such as Ollama)

Incoming requests pass through client authentication (`auth.rs`), request-side DLP inspection (`dlp_inspect.rs`), and single-binding route selection (`route.rs`, projected via `free_config.rs`). Outgoing SSE/JSON responses are buffered per tool call (`response.rs`, `streaming.rs`, `bridge_streaming.rs`) so unsafe tool calls are blocked or replaced before the client receives them.

### Hook Gateway (`crates/proxy/src/hook_gateway/`)
Host plugins for tools whose model traffic stays direct (Claude Code, Codex, Antigravity, OpenCode, Pi, Vibe, ZCode) submit pre-execution tool calls to `POST /v1/hooks/tool-call` and report outcomes to `POST /v1/hooks/tool-outcome`.
- `hook_gateway/mod.rs` normalizes each host's tool schema, deduplicates tool calls already inspected on the HTTP proxy path (`hook_gateway/dedupe.rs`), flags unmapped/unclassified tools for judge review, and invokes the shared `SafetyPipeline`.
- Session mode overrides (such as time-bounded audit/offline controls stored in an owner-only ledger) are validated in `hook_gateway/session_modes.rs` and `mw_core::session_modes`.

### MCP Stdio Gateway (`crates/proxy/src/mcp_gateway/`)
Running `mw-proxy mcp [--config <PATH>] -- <command...>` launches a child MCP server over stdio, frames JSON-RPC messages (`mcp_gateway/framing.rs`), scans `tools/list` for poisoned tool descriptions, evaluates every `tools/call` invocation through the same `SafetyPipeline` (including live `Ask` holds wired to `approvals_registry`), and blocks denied calls before they reach the child server.

---

## 2. Command AST, Facts, and Heuristic Engine (`crates/core/src/`)

All shell and tool-call inspection lives in `mw-core` as pure, non-executing analysis:

- **Tolerant Command Parser & Facts (`command_ast.rs`, `command_facts/`)**:
  - `command_facts/syntax.rs` & `compound.rs` parse POSIX/Bash pipelines, subshells, heredocs, variable assignments, and compound commands without spawning a shell.
  - `command_facts/wrappers.rs` & `wrapper_tools.rs` unwrap execution wrappers (`env`, `sudo`, `timeout`, `xargs`, `nohup`, `nice`, `stdbuf`, `rtk`, etc.) to expose the underlying command and operands.
  - `command_facts/dialect.rs` & `walk.rs` resolve interpreter invocations (`sh -c`, `python -c`, `node -e`, PowerShell/WSL static command forms) and relative working directories (`CallCwd`).
- **Command Normalizer (`command_normalizer.rs`)**: Detects obfuscated payloads (nested `eval`, base64 pipe decoding, hex/octal escapes, split-token evasion).
- **Python Static Analyzer (`python_hazards.rs`)**: Inspects inline Python scripts and heredocs for process execution, network sockets, dynamic imports, and file writes outside bounded text edits.
- **Heuristic Engine (`heuristic.rs`, `heuristic/`)**:
  - Evaluates deterministic rules covering destructive filesystem operations (`rm -rf /`, system writes), credential exfiltration (`credential_paths.rs`), plugin/config sabotage (`heuristic/plugin_switch_off.rs`), protected ModelWarden file tampering (`protected_files.rs`), shell-script execution, and custom operator blocklists.
  - Emits one of three deterministic outcomes: **Allow**, **Flag** (requires LLM judge review, or fails closed if running heuristics-only/on-error), or **Block** (immediate deny without calling the judge).

---

## 3. Wrapper File Inspection (`crates/wrapper/`, `crates/proxy/src/judge_files/`)

When a command executes or references local scripts/files (for example, `sh ./deploy.sh` or `python3 scripts/fix.py`), heuristics alone cannot judge opaque file contents.

- **`mw-wrapper` (`crates/wrapper/src/file_inspect.rs`)** provides read-only filesystem inspection using safe Unix file-descriptor traversal (`rustix`) to prevent symlink races, device-node reads, and workspace escapes.
- **`JudgeFileGuard` (`crates/proxy/src/judge_files.rs`, `judge_files/`)**:
  - Anchors relative paths strictly to the session's reported working directory (`cwd` or configured `workspace_root`); unknown roots refuse relative reads explicitly rather than falling back to the proxy's own process directory.
  - Refuses credential-sensitive files (`mw_core::credential_paths`), protected ModelWarden state files, and untrusted world-writable files.
  - Hydrates bounded excerpts of executed scripts (`judge_files/executed.rs`), referenced files, and static binary metadata (`judge_files/binary_facts.rs`) so the judge sees what a script actually does.

---

## 4. Judge Pipeline & Context Assembly (`crates/proxy/src/judge_context.rs`, `judge_client.rs`, `crates/core/src/judge_*.rs`)

When heuristics flag a call and a BYO judge provider is configured:

1. **Single-Slot Concurrency Limiter (`crates/proxy/src/pipeline/capacity.rs`)**: Community Edition enforces a fixed limit of **1 concurrent judge evaluation** with FIFO waiter queuing and clean cancellation when clients disconnect.
2. **Secret Masking (`crates/core/src/judge_mask.rs`)**: Literal API keys, tokens, and PEM blocks are masked before sending payloads or file/script headers to the external judge provider, while preserving shell expansions (`$(...)`, `$VAR`) so exfiltration attempts remain visible.
3. **Context Assembly (`crates/proxy/src/judge_context.rs`)**: Assembles bounded user-intent excerpts, tool-call arguments, hydrated script/file snippets, and optional context sinks while stripping untrusted/imitated relay markers.
4. **Default Constitution (`crates/core/src/judge_constitution.rs`)**: Community Edition uses the built-in default safety constitution (custom judge constitutions, managed judges, and multi-judge self-consistency are not enabled in Community Edition).
5. **Judge Execution & Verdict Parsing (`crates/proxy/src/judge_client.rs`, `crates/core/src/judge_core.rs`)**: Calls the configured BYO judge provider over OpenAI/Anthropic/Gemini formats, optionally handles bounded read-only judge tool calls (`judge_tools.rs`), and parses the structured JSON verdict (`Allow`, `Ask`, `Deny`) with strict anti-spoofing bounds.

---

## 5. Local Approvals, Fail-Closed Enforcement, Kill Switch, and Audit Logging

- **Arbitration (`crates/core/src/arbitration.rs`, `crates/proxy/src/pipeline.rs`)**: Combines heuristic findings, judge verdicts, behavioral/loop detectors (`behavioral.rs`), circuit breaker state (`circuit_breaker.rs`), and manual allocations (`allocations/`) under fixed default thresholds.
- **Local Interactive Approvals & Fail-Closed Defaults**: Pending `Ask` decisions (including live `mw-proxy mcp` holds) enter the local `DecisionRegistry` and can be inspected or resolved via `mw-proxy approvals list`, `mw-proxy approve <token>`, and `mw-proxy deny <token>`. Unanswered holds expire fail-closed to `Deny`, `approvals.mode = "off"` folds `Ask` directly to `Deny`, and judge errors/timeouts fail closed (`on_error: deny`) by default.
- **Pre- and Post-Judge Kill Switch (`crates/core/src/kill_switch.rs`, `crates/proxy/src/pipeline.rs`)**: The kill switch can be engaged via the sentinel file, signal (`SIGUSR1`), or config reload. It is checked both before evaluation and immediately after judge completion so an activation while a judge call is in flight still vetoes the call.
- **Redacted Evidence Chain & In-Memory Live Audit Events (`crates/core/src/audit.rs`, `audit_chain.rs`, `redaction.rs`)**: Every decision passes through credential redaction (`redaction.rs`) and records a bounded in-memory live audit event alongside a tamper-evident hash-chained (and optionally Ed25519-signed) baseline evidence record (`audit_chain_evidence.jsonl`). Persistent daily JSONL audit history (`audit.persist_enabled`) and Session Replay are Commercial Pro/Enterprise features.
- **Hot Config Reload (`crates/proxy/src/config_watcher.rs`, `config_application.rs`, `free_config.rs`)**: Watches the protected JSON config file, validates schema + Community Edition constraints (loopback host, immutable `/thresholds`, single-binding routes, built-in alert delivery only) before atomically publishing the new snapshot.

---

## 6. Host Plugins (`modelwarden/plugins/`)

All seven host plugins are standalone, zero-third-party-dependency integrations targeting Linux coding CLIs:

| Plugin Directory | Target Host | Integration Mechanism |
| --- | --- | --- |
| `agy_plugin/` | Antigravity | Pre-invocation & PreToolUse/PostToolUse hooks + destination checks |
| `claude_code_plugin/` | Claude Code | PreToolUse, PostToolUse, SessionStart, prompt-expansion hooks + launch marker |
| `codex_plugin/` | OpenAI Codex CLI | PreToolUse/PostToolUse hooks (`modelwarden_hook.py`) + MCP routing helper |
| `opencode_plugin/` | OpenCode 1 & 2 | Session/identity header injection + pre-tool hook + shell launch marker |
| `pi_plugin/` | Pi | Extension hook intercepting tool calls against local proxy |
| `vibe_plugin/` | Mistral Vibe | `hooks.toml` strict pre-tool & post-tool hook wrapper |
| `zcode_plugin/` | ZCode | Pre-tool hook & model catalog sync helper |

Every plugin fails **closed** (blocking tool execution) by default if the local proxy is unreachable, returns an invalid verdict, or rejects the client key, unless the user explicitly opts into `MODELWARDEN_FAIL_OPEN=1`.
