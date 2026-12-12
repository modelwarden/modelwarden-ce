# ModelWarden for Antigravity (`agy`)

This native Antigravity plugin checks every tool call Antigravity is about to run with your local ModelWarden proxy (`POST /v1/hooks/tool-call`) before execution. ModelWarden applies the same heuristics, file inspection, judge, arbitration, approvals, and audit logging used for proxied traffic, without touching Antigravity's own model connection or sign-in.

## What this plugin does

- **PreToolUse (`matcher: "*"`, timeout 3600 s):**
  - Maps Antigravity's native effect-capable tool calls (`run_command`, `shell_exec`, `send_command_input`, `read_file`, `view_file`, `write_file`, `write_to_file`, `edit_file`, `replace_file_content`, `multi_replace_file_content`, `call_mcp_tool`, `search_web`, `read_url_content`, `web_fetch`) to ModelWarden's canonical tool shapes so all heuristic rules, protected-file guards, file hydration, and judge checks run identically to Claude Code.
  - Starting with 0.1.3, the plugin recognises read-only task and subagent queries, terminal reads, local searches and messages to local agents when their arguments match the expected format. These calls still pass through ModelWarden.
  - Unknown tools, unexpected arguments and requests that change task state are marked `tool_unmapped: true` for Judge review. For example, checking a task's status and changing that task are separate operations.
  - Sends bounded, NFKD record-escaped conversation context from the session transcript plus `lastUserInput` (never tool results, `thinking`, or the transcript path itself).
  - Never emits `"allow"`, `"ask"`, or `"force_ask"`. An allowed call prints empty stdout (no opinion, preserving Antigravity's own permission flow). A denied call prints `{"decision":"deny","reason":"..."}` with the audit link when available.
  - Holds `Ask` verdicts in the local approvals CLI (`mw-proxy approvals` / `mw-proxy approve <token>` / `mw-proxy deny <token>`) until approved, denied, or expired (verified past 60 s under `timeout: 3600`).
  - **Fail-closed by default:** unreachable proxy, timeout, malformed response, or destination mismatch block the tool call unless `MODELWARDEN_FAIL_OPEN=1` is set. Empirically verified on Antigravity CLI 1.5.20 that a missing Node.js interpreter (exit 127), a non-zero hook exit, and a killed hook timeout all natively block the tool call before execution.
  - Dynamically scales its wait from the proxy's `hook_budget_ms` and persists changes in a detached writer after answering so cache I/O never delays a verdict.
- **PostToolUse (`matcher: "*"`, timeout 15 s):**
  - Sends identifiers only (`client`, `session_id`, `tool_use_id`, `tool_name`, `ran` / `failed`) to `POST /v1/hooks/tool-outcome` with a 2 s timeout. Never blocks or modifies tool results.
- **SessionStart (timeout 15 s):**
  - Checks `GET /health`, warms `hook_budget_ms` for the session, and warns if the proxy is unreachable.
- **PreInvocation (timeout 15 s) — Discoverable `/` slash commands & per-session modes:**
  - Bundled plugin skills expose all five ModelWarden commands directly in Antigravity's `/` menu (and also accept `modelwarden: <cmd>` or `/modelwarden-agy:<cmd>`), terminating the turn before the model runs:
    - `/modelwarden-status` — show plugin version, proxy health, key source, fail policy, active session mode, and local config / approvals CLI details
    - `/modelwarden-audit [duration]` — record only, no blocks (default 2h)
    - `/modelwarden-heuristics-only [duration]` — hard rules still block, judge skipped (default 2h)
    - `/modelwarden-offline [duration]` — skip ModelWarden hooks locally for this session (default 2h)
    - `/modelwarden-on` — clear local Offline mode and restore normal enforcement

## Known Limits

- **Untrusted workspace prompt before `cwd` is confirmed:** If Antigravity invokes `PreToolUse` without a valid working directory (`cwd` missing or empty), the plugin omits `cwd` and sends the request so the proxy evaluates it fail-closed without assuming a workspace root.

## Install (Linux, macOS, Windows)

Requires Node.js 18+ on `PATH` and a running ModelWarden proxy.

1. Install the native plugin directly from this repository with Antigravity CLI:
   ```bash
   agy plugin install ./modelwarden/plugins/agy_plugin/modelwarden-agy
   ```
   (Or copy the `modelwarden-agy/` directory into `~/.gemini/config/plugins/modelwarden-agy/` on Linux/macOS or `%USERPROFILE%\.gemini\config\plugins\modelwarden-agy\` on Windows.)
2. Verify the plugin is installed and valid:
   ```bash
   agy plugin list
   agy plugin validate ./modelwarden/plugins/agy_plugin/modelwarden-agy --strict
   ```
3. Start a fresh `agy` session and run a benign command (e.g. `pwd`). With allowed-call logging enabled (`audit.enabled` and `audit.log_allowed`), verify it appears in ModelWarden's local audit logs under provider `hook:antigravity`.

## Configuration (Environment Variables)

- `MODELWARDEN_BASE_URL` — explicit proxy base URL (overrides discovery file and packaged `defaults.json`).
- `MODELWARDEN_DISCOVERY_FILE` — custom path to ModelWarden's `client.json` discovery file.
- `MODELWARDEN_CLIENT_API_KEY` — static client Bearer key (never logged).
- `MODELWARDEN_CLIENT_KEY_HELPER` / `MODELWARDEN_CLIENT_KEY_HELPER_TTL_SECONDS` — command that prints a client key on stdout (cached privately with single 401 refresh).
- `MODELWARDEN_FAIL_OPEN=1` — allow tool calls when the proxy is unreachable or errors (off by default).
- `MODELWARDEN_SEND_CONTEXT=0` — omit conversation transcript excerpts from hook payloads.
- `MODELWARDEN_SEND_HOST_IDENTITY=0` — omit `host` and `project_dir` display metadata.
- `MODELWARDEN_HOLD_SECS` — cap Approvals hold wait (10–540 seconds).
- `MODELWARDEN_PARENT_SESSION` — optional parent session ID for child-agent audit attribution.
