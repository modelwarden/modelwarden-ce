# ModelWarden Host Plugin API (`v1`)

ModelWarden ships native plugins for **Claude Code**, **Codex**, **OpenCode**, **ZCode**, **pi**, **Mistral Vibe**, and **Antigravity**, and exposes a clean, documented HTTP JSON contract so anyone can connect another coding agent or custom harness without modifying the proxy binary.

> **Security model:** Host plugins are **fail-closed by default**. If the proxy is unreachable, returns a non-200 status, times out, or returns an invalid verdict, the plugin denies the tool call unless the operator explicitly opted into `MODELWARDEN_FAIL_OPEN=1`. A plugin never suppresses its host's own permission dialog — returning `"none"` simply means ModelWarden has no objection.

---

## 1. Proxy Discovery & Authentication

Plugins resolve the proxy address and client API key in strict precedence order:

1. **`MODELWARDEN_BASE_URL`** (e.g. `http://127.0.0.1:3758` or `https://proxy.example.test:3758`) and **`MODELWARDEN_CLIENT_API_KEY`**.
2. **Local discovery file (`client.json`)** — used only when `MODELWARDEN_BASE_URL` is unset, the file is owned by the current user, is not group/world-writable, is not a symlink, and the recorded `pid` is alive on the local host:
   - Linux: `${XDG_CONFIG_HOME:-~/.config}/modelwarden/client.json`
   - macOS: `~/Library/Application Support/modelwarden/client.json`
   - Windows: `%APPDATA%\modelwarden\client.json`
3. **Default local fallback:** `http://127.0.0.1:3758`.

Send the client key **only** in the HTTP `Authorization: Bearer <key>` header. Never print, log, or include it in deny messages or tool outputs.

---

## 2. Pre-Tool Check — `POST /v1/hooks/tool-call`

Call this endpoint **before** the host executes a tool.

### Request Body (`application/json`)

| Field | Type | Required | Description |
|---|---|---|---|
| `client` | string | Yes | Short harness identifier (e.g. `"claude-code"`, `"codex"`, `"my-agent"`). |
| `plugin_version` | string | Recommended | Semantic version of your plugin (e.g. `"0.1.0"`). |
| `client_os` | string | Recommended | `"linux"`, `"darwin"`, or `"win32"`. Required for remote multi-peer file inspection. |
| `session_id` | string | Yes | Stable conversation/session ID (1–256 printable ASCII chars, no whitespace). For subagents, pass the parent's `session_id` and put the child ID in `agent_id`. |
| `agent_id` | string | Optional | Subagent identifier (1–128 chars of `A-Za-z0-9._-`). |
| `tool_name` | string | Yes | Model-facing tool name (e.g. `"bash"`, `"read_file"`, `"write_file"`, `"mcp__server__tool"`). |
| `tool_input` | object/null | Yes | Structured arguments object for the tool call. |
| `tool_use_id` | string | Optional | Host's per-call identifier (enables server-side dedupe when traffic also passes through the proxy). |
| `tool_unmapped` | boolean | Optional | Set `true` if your plugin could not normalize a host-specific tool name, forcing Judge review instead of heuristic skip. |
| `cwd` | string | Optional | Current working directory of the agent. |
| `project_dir` | string | Optional | Project root directory, if distinct from `cwd`. |
| `host` | string | Optional | Machine hostname for audit attribution (never used for authorization). |
| `client_deadline_ms` | integer | Recommended | Remaining hook timeout budget in milliseconds so the proxy answers before the host kills the hook. |
| `context` | object | Optional | Recent conversation context (`{ "messages": [{ "role": "user" \| "assistant", "content": "..." }], "latest_requests": "1" }`). Never send chain-of-thought reasoning blocks, tool outputs, or raw transcript file paths. |

### Response Body (`200 OK`, `application/json`)

```json
{
  "decision": "none",
  "reason": "",
  "notice": null,
  "hook_budget_ms": 240000,
  "details": {
    "audit_url": "/admin/audit?event=..."
  }
}
```

| `decision` | Required Plugin Action |
|---|---|
| `"none"` | Allow the host's own permission flow to continue. Never force-approve on the host's behalf. Surface `notice` (if present) on stderr/toast without altering the allow result. |
| `"deny"` | Block the tool call and return `reason` (plus `audit_url` if valid relative `/admin/...`) so the model sees why it was refused. |
| `"ask"` | If the host supports native interactive confirmation, prompt the user; otherwise fail closed and deny with `reason`. Never fail-open on `"ask"` or `"deny"`. |
| Any other value / non-200 / error | Fail closed (deny) unless `MODELWARDEN_FAIL_OPEN=1`. |

---

## 3. Post-Tool Outcome — `POST /v1/hooks/tool-outcome`

Best-effort informational report after a tool finishes. Always exit `0` silently on errors with a short timeout (~2 s). Send **identifiers only** — never tool inputs or tool outputs.

```json
{
  "client": "my-agent",
  "session_id": "sess-0001",
  "tool_use_id": "call-42",
  "tool_name": "bash",
  "outcome": "ran"
}
```

Valid `outcome` values: `"ran"`, `"failed"`, `"denied"`, `"skipped"`.

---

## 4. Session Mode Commands — `POST /v1/hooks/session-mode`

Allows the human operator to switch a single session into `/audit`, `/heuristics-only`, `/offline`, `/on`, or query `/status`. Session mode changes are signed by the proxy and enforced server-side (and optionally verified offline via the Ed25519-signed `session-modes.json` ledger beside `client.json`).

---

## 5. Reference Implementation

See [`examples/minimal-host-plugin/`](../examples/minimal-host-plugin/) for a complete, zero-dependency ~90-line Node.js plugin implementing discovery, fail-closed pre-tool checks, and silent post-tool outcome reporting.
