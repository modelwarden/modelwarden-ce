# Host Plugin Correlation Context, Soft-Restart Resilience & Structured Denials

All seven ModelWarden host plugins (**Antigravity**, **Claude Code**, **Codex**, **Mistral Vibe**, **OpenCode**, **pi**, and **ZCode**) share three runtime contracts for observability, upgrade resilience, and clear policy boundaries.

## Shared capabilities and host controls

The seven plugins submit tool calls for a verdict before the host executes them. They carry session and call identity, can include conversation context, and default to blocking a call when its check fails. With approvals enabled, Claude Code and ZCode can present their native permission dialog alongside local approvals, interactive pi can present its own confirmation while an approval hold is active, and Codex, OpenCode, Mistral Vibe, and Antigravity can wait for the proxy to resolve an `Ask`. The host retains its own permission checks after ModelWarden releases a call.

The session-mode ledger supports Audit, Heuristics only, and signed Offline for all seven hosts, and owners can return a session to normal enforcement with On:

| Host | Owner controls | Model routing provided by the plugin |
|---|---|---|
| Claude Code | Namespaced commands in Claude Code | Hook-only integration using the host's own provider |
| Codex | Whole-message commands (`$modelwarden` / `/skills`) with native hooks enabled | Managed route profile and model catalog |
| OpenCode | Registered `/modelwarden-*` commands | ModelWarden provider and model catalog |
| pi | Registered `/modelwarden-*` commands | ModelWarden provider and model catalog |
| ZCode | Plugin commands and whole-message commands | ModelWarden model synchronization |
| Antigravity | Plugin skills and whole-message commands | Hook-only integration using the host's own provider |
| Mistral Vibe | Signed Offline is checked locally per session. Vibe 3.0.4 exposes tool and agent hooks only. | Hook-only integration using the host's own provider |

## 1. Generic Correlation Context Headers

Every hook request (`POST /v1/hooks/tool-call`, `POST /v1/hooks/tool-outcome`, `POST /v1/hooks/session-mode`, `POST /v1/hooks/session-goal`, `POST /v1/hooks/stop`, and `POST /v1/hooks/permission-hold` where supported) can carry optional correlation headers so terminal multiplexers (`tmux`, WezTerm), CI runners (GitHub Actions, GitLab CI), and custom orchestrators can correlate tool checks across panes, restarts, and runs without hardcoding any host-specific software.

| HTTP Header | Direct Env Var (Highest Priority) | Optional `client.json` `env_context_map` Key | Notes |
|---|---|---|---|
| `X-ModelWarden-Terminal-Id` | `MODELWARDEN_TERMINAL_ID` | `terminal_id` | Stable pane/window identifier (for example `TMUX_PANE` or `WEZTERM_PANE`). |
| `X-ModelWarden-Terminal-Generation` | `MODELWARDEN_TERMINAL_GENERATION` | `terminal_generation` | Monotonic restart/respawn generation counter for a reused terminal ID. |
| `X-ModelWarden-Parent-Session-Id` | — | — | Optional parent session correlation identifier for subagent isolation and attribution. |
| `X-ModelWarden-Run-Id` | `MODELWARDEN_RUN_ID` | `run_id` | Workflow or CI execution identifier (for example `GITHUB_RUN_ID` or `CI_JOB_ID`). |
| `X-ModelWarden-Agent-Label` | `MODELWARDEN_AGENT_LABEL` | `agent_label` | Human- or machine-readable worker label. |
| `X-ModelWarden-Client-Pid` | `MODELWARDEN_CLIENT_PID` | `client_pid` | Numeric positive integer PID; falls back to the host process/parent PID when unset or non-numeric. |
| `X-ModelWarden-Tty-Dev` | `MODELWARDEN_TTY_DEV` | `tty_dev` | Controlling TTY device path when available (for example `SSH_TTY` or `/dev/pts/3`). |

### Configuring `env_context_map` in `client.json`

Instead of exporting `MODELWARDEN_*` variables in every launcher, you may add an optional `env_context_map` object to the user-owned discovery file (`client.json`, or `MODELWARDEN_DISCOVERY_FILE`):

```json
{
  "version": 1,
  "base_url": "http://127.0.0.1:3758",
  "pid": 12345,
  "env_context_map": {
    "terminal_id": "TMUX_PANE",
    "run_id": "GITHUB_RUN_ID",
    "tty_dev": "SSH_TTY"
  }
}
```

### Sanitization & Privacy Guarantees

- Direct `MODELWARDEN_*` environment variables always take precedence over `env_context_map`.
- Every header value is stripped of ASCII/C1 control characters and non-printable-ASCII bytes, trimmed, and capped at **128 characters**.
- Headers whose sanitized value is empty are omitted (never sent empty).
- Only the six keys above are read from `env_context_map`. Unmapped environment variables are never forwarded, and secret-named environment variables (matching `API_KEY`, `SECRET`, `TOKEN`, `PASSWORD`, `PRIVATE_KEY`, `CREDENTIAL`, `AUTH`, `COOKIE`, `BEARER`) are ignored even if listed in `env_context_map`.
- `client.json` must be a regular file owned by the current user and not group- or world-writable.

## 2. Bounded Soft-Restart Reconnect on Pre-Tool Checks

During a local `mw-proxy` restart or upgrade (typically a 1–2 second listener gap), the initial idempotent `POST /v1/hooks/tool-call` check uses a **strictly bounded retry window** so active agent turns survive brief restarts without aborting:

- **Retryable errors ONLY:** connection refused (`ECONNREFUSED` / `ConnectionRefusedError`) or connection reset before any HTTP response is received (`ECONNRESET` / `RemoteDisconnected` / `UND_ERR_SOCKET`).
- **Bounded budget:** up to **2.5 seconds** total elapsed time (default backoff steps: `150 ms`, `300 ms`, `600 ms`, `900 ms`). For automated tests, `MODELWARDEN_SOFT_RESTART_RETRY_MS` (capped at `2500`) can narrow the retry window (for example `30` or `20,40,80,120`, or `0` to disable retries).
- **Hard fail-closed invariants:**
  - HTTP 4xx/5xx responses are **never** retried (except the existing single 401 key-helper refresh where supported).
  - `deny` and `ask` verdicts are **never** retried.
  - Errors occurring after response headers have been received are **never** retried.
  - Retries never exceed the hook's overall deadline.
  - If the proxy remains unreachable after the bounded retry window, the plugin still **fails closed** (`deny`, unless `MODELWARDEN_FAIL_OPEN` is explicitly enabled) with a crisp single-line message containing no raw HTML or stack traces.

## 3. Structured Policy & Extension Denial Formatting

When the proxy returns structured `{ code, rule_id, reason }` fields in a `deny` or `ask` verdict (for example from a heuristic rule or server extension), all plugins format the decision reason cleanly as:

- `[<rule_id>] <reason> (code: <code>)` when both `rule_id` and a distinct `code` are present;
- `[<rule_id>] <reason>` when `rule_id` is present without a distinct `code`;
- `[<code>] <reason>` when a non-licence `code` is present without `rule_id`.

Plain verdicts without `rule_id`/`code` and licence-admission refusal codes (`license_required`, `update_required`, `license_api_locked`, `license_credential_unavailable`) keep their existing messages verbatim.
