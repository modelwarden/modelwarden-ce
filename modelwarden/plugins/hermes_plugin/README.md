# ModelWarden for Hermes Agent

Native plugin and shell-hook bridge targeting **Hermes Agent v0.14.0+**. Evaluates
every Hermes tool call against your local ModelWarden proxy (`POST /v1/hooks/tool-call`)
before execution, reports tool outcomes (`POST /v1/hooks/tool-outcome`), injects
ModelWarden notices (such as JIT ADR briefings) via `pre_llm_call`, and supports
`/modelwarden-*` session directives.

## Shell hook input size

The hook estimates how much input it can safely parse from available memory.
Set `MODELWARDEN_MAX_STDIN_BYTES` to a positive integer to use a smaller
limit. The hook counts UTF-8 bytes. Exceeding the limit invokes the configured
failure policy. It never sends a truncated command for approval.

## Requirements

- Hermes Agent v0.14.0 or newer
- Python 3.9+ (standard library only — zero extra packages required)
- A running ModelWarden proxy (`https://modelwarden.ai`)

## Install (Native Hermes Plugin — Recommended)

Run the non-destructive installer:

```sh
python3 install.py
```

This copies the plugin into `~/.hermes/plugins/modelwarden/` (respecting `$HERMES_HOME`
or `--hermes-home`) and adds `modelwarden` to `plugins.enabled` in `~/.hermes/config.yaml`.
It **preserves** your existing `config.yaml`, `cli-config.yaml`, sibling plugins,
MCP servers, and third-party hooks untouched.

Verify or uninstall at any time:

```sh
python3 install.py --check
python3 install.py --uninstall
```

You can also activate or deactivate the plugin with Hermes directly:

```sh
hermes plugins enable modelwarden
hermes plugins disable modelwarden
```

## Alternative: Hermes Shell-Hook Mode

`modelwarden_hermes.py` also speaks Hermes's `agent/shell_hooks.py` stdin/stdout JSON
protocol (`{"action": "block", "message": "..."}` for `pre_tool_call` and
`{"context": "..."}` for `pre_llm_call`). To wire it via `~/.hermes/cli-config.yaml`
alongside any existing third-party hooks, append entries under `hooks:`:

```yaml
hooks:
  pre_tool_call:
    - command: "python3 ~/.hermes/plugins/modelwarden/modelwarden_hermes.py"
      timeout: 120
  post_tool_call:
    - command: "python3 ~/.hermes/plugins/modelwarden/modelwarden_hermes.py"
      timeout: 10
  pre_llm_call:
    - command: "python3 ~/.hermes/plugins/modelwarden/modelwarden_hermes.py"
      timeout: 15
```

Approve the hooks on first run or pass `--accept-hooks` / `HERMES_ACCEPT_HOOKS=1`.

## Tool Canonicalization

Hermes tool names are mapped to ModelWarden's canonical tool shapes so heuristic
rules, protected-file guards, and the Judge evaluate them consistently:

| Hermes tool | ModelWarden canonical tool | Notes |
|---|---|---|
| `terminal` | `Bash` | Preserves `command`, `workdir`, `timeout`, `background`, `pty` |
| `read_file` | `Read` | Maps `path` → `file_path` |
| `write_file` | `Write` | Maps `path` → `file_path` and `content` |
| `patch` | `Edit` | Maps `path` → `file_path` (`replace` and `patch` modes) |
| `search_files` | `Grep` / `Glob` | `target="files"` → `Glob`; otherwise `Grep` |
| `web_search` | `WebSearch` | Preserves `query` |
| `web_extract` | `WebFetch` | Maps first URL in `urls` to `url` |
| `mcp_*` / `mcp__*` | Preserved verbatim | Full MCP tool name and arguments preserved |
| Other tools (`execute_code`, `delegate_task`, etc.) | Preserved verbatim | Flagged `tool_unmapped: true` so the Judge reviews them |

## Session Directives & Emergency Offline Override (`mw disable <duration>`)

Normally Hermes connects every tool call to ModelWarden (fail-closed) and exposes
the `ModelWarden` model provider in `/model` with live `/v1/models` route discovery.
If ModelWarden ever goes down or misbehaves, you can temporarily bypass checks
without getting locked out — via slash command, plain prompt, or shell CLI:

- **`mw disable 2h`** / **`/mw disable 4hours`** / **`/modelwarden-offline 30m`** —
  immediately disables ModelWarden tool checks for this session (default `2h`;
  accepts `30m`, `2h`, `4hours`, `1.5h`, `for 3 hours`, `7d`, `forever`).
  Add `all` (`mw disable all 2h` / `/modelwarden-offline-all 2h`) to apply across
  every Hermes session on this machine.
  **Works even when ModelWarden is unreachable, hung, or returning HTTP 5xx** by
  writing an owner-only (`0600`) local override in `~/.config/modelwarden/session-mode-local/owner-v2/hermes/`
  and reporting it to `/v1/hooks/session-mode/local-report` when ModelWarden recovers.
- **`mw enable`** / **`/mw enable`** / **`/modelwarden-on`** (or **`mw enable all`** / **`/modelwarden-on-all`**) — ends any active
  override or session mode and restores full fail-closed checks immediately.
- **`hermes mw disable 2h`** / **`hermes mw enable`** / **`hermes mw status`** —
  shell-level CLI subcommand for emergencies from outside an interactive session.
- **`/mw refresh`** / **`/modelwarden-refresh`** — refresh the live `/v1/models` route catalog from ModelWarden.
- **`/mw audit [duration]`** / **`/modelwarden-audit [duration]`** — record verdicts only, block nothing.
- **`/mw heuristics-only [duration]`** / **`/modelwarden-heuristics-only [duration]`** — hard rules block, Judge skipped.
- **`/mw goal [text | clear]`** / **`/modelwarden-goal [text | clear]`** — pin or clear the session goal across compaction (`POST /v1/hooks/session-goal`).
- **`/mw judge [text | + more | add more | show | clear]`** / **`/modelwarden-append-extra-judge-instructions ...`** — manage per-session Judge instructions (`POST /v1/hooks/session-judge-instructions`).
- **`mw status`** / **`/mw status`** / **`/modelwarden-status`** — display plugin version, proxy reachability, key source, fail policy, output redaction policy, cached route count, and any active offline expiry.

## Full Fleet Hook & Environment Parity

- **Live approval holds (`MODELWARDEN_HOLD_SECS`):** held `ask` tool calls wait on `/admin/approvals` (clamped `[10, 540]`s) and proceed automatically when approved, following the v1.1 wire wait (`280s` fail-closed / `250s` fail-open, dynamically extending with `hook_budget_ms`).
- **Post-tool output DLP redaction (`transform_tool_result`):** when `hooks.output_redaction` is enabled on the proxy, tool outputs are scanned/redacted or blocked in place before entering conversation context (honoring `fail_open` / `fail_closed` policies).
- **Stop / Completion Guard (`on_session_end` & `subagent_stop`):** reports turn completion to `/v1/hooks/stop` (releasing file leases and bouncing incomplete turns once via `ctx.inject_message`; honors `MODELWARDEN_STOP_TIMEOUT_MS` and `MODELWARDEN_STOP_STRICT`).
- **Live Traffic prompt ping (`MODELWARDEN_LIVE_PROMPT`):** non-blocking `POST /v1/hooks/live-prompt` when enabled or advertised in `client.json`.
- **Full settings & failover parity:** honors `MODELWARDEN_SETTINGS_FILE` / `~/.config/modelwarden/settings.json`, `MODELWARDEN_CLIENT_API_KEY_FILE`, `MODELWARDEN_CA_CERT` / `MODELWARDEN_CA_CERT_PATH`, `MODELWARDEN_CONNECT_TIMEOUT_MS`, `MODELWARDEN_FAILOVER_COOLDOWN_MS` (persisted in `0600` `endpoint-health.json`), `MODELWARDEN_LOAD_BALANCE`, `MODELWARDEN_NO_CONTEXT` / `MODELWARDEN_SEND_CONTEXT`, `MODELWARDEN_SEND_HOST_IDENTITY`, and correlation headers (`MODELWARDEN_RUN_ID`, `MODELWARDEN_AGENT_LABEL`, `MODELWARDEN_PARENT_SESSION`, `MODELWARDEN_TERMINAL_ID`, `MODELWARDEN_TERMINAL_GENERATION`, `MODELWARDEN_CLIENT_PID`).

## Optional: Route Hermes LLM Traffic Through ModelWarden

`install.py` also installs the native Hermes model-provider profile to
`~/.hermes/plugins/model-providers/modelwarden/` without changing your active
`model:` in `~/.hermes/config.yaml`. Run `/model` in Hermes and select
**ModelWarden** to dynamically list and route through your configured ModelWarden
`/v1/models` routes. The profile forwards the reasoning effort Hermes supplies
for the session, including an explicit request to turn reasoning off. With no
choice from Hermes, the route keeps its own default. On refresh the picker
also learns each route's image, tool and reasoning support and context size.
If you set a base URL in Hermes, use the same proxy as the plugin.

If `/mw disable <duration>` is invoked while actively routed
through ModelWarden and `fallback_providers` is configured in `config.yaml`, the
plugin automatically switches to the fallback provider for the session and restores
ModelWarden on `/mw enable`.

## Address, Failover, and Client Key Discovery

Before each request, the plugin resolves the ModelWarden proxy in this order:

1. `MODELWARDEN_URLS` (comma-separated failover list) or `MODELWARDEN_BASE_URL` (e.g. `https://proxy.example.test`)
2. Running proxy discovery file `client.json` (`$MODELWARDEN_CLIENT_FILE`, `$MODELWARDEN_DISCOVERY_FILE`, or `~/.config/modelwarden/client.json` on Linux, `~/Library/Application Support/modelwarden/client.json` on macOS, `%APPDATA%\modelwarden\client.json` on Windows), honoring `endpoints` priority order and failover on transport errors or HTTP 502/503/504
3. Built-in local fallback: `http://127.0.0.1:3758`

Non-loopback `http://` addresses are refused (use `https://`). Client keys are
resolved without ever printing or logging secrets:

1. `MODELWARDEN_CLIENT_API_KEY` or `MODELWARDEN_API_KEY`
2. `MODELWARDEN_CLIENT_KEY_HELPER` (command printing a short-lived key on stdout)
3. `client.json`'s `client_key` (`none`, `inline`, or owner-only `file`), sent only to the endpoint discovered from `client.json`

## Fail-Closed Guarantees and Notices

- **Fail-closed by default:** if ModelWarden is unreachable, rejects the key (HTTP 401), or returns an invalid verdict, `pre_tool_call` blocks the tool call with a clear reason and remediation steps unless an active confirmed `/modelwarden-offline` grant is in effect or `MODELWARDEN_FAIL_OPEN=1` is explicitly set.
- **JIT notices / ADR briefings:** any `notice` field returned on a ModelWarden verdict is queued per session and injected once into the next `pre_llm_call` via `{"context": ...}`.

## Running Tests

```sh
python3 -m unittest discover -s tests -p 'test_*.py'
```
