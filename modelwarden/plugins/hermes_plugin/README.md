# ModelWarden for Hermes Agent

Native plugin and shell-hook bridge targeting **Hermes Agent v0.14.0+**. Evaluates
every Hermes tool call against your local ModelWarden proxy (`POST /v1/hooks/tool-call`)
before execution, reports tool outcomes (`POST /v1/hooks/tool-outcome`), injects
ModelWarden notices (such as JIT ADR briefings) via `pre_llm_call`, and supports
`/modelwarden-*` session directives.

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
It **preserves** your existing `config.yaml`, `cli-config.yaml`, sibling plugins
(such as `memhole`), MCP servers, and third-party hooks untouched.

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

## Session Directives (Slash Commands)

Available both as native Hermes slash commands and via `pre_llm_call` prompt lines:

- `/modelwarden-offline [duration]` — skip ModelWarden checks for this session (default `2h`, e.g. `30m`, `8h`, `7d`, `forever`)
- `/modelwarden-audit [duration]` — record verdicts only, block nothing
- `/modelwarden-heuristics-only [duration]` — hard rules block, Judge skipped
- `/modelwarden-on` — end any active session mode and restore full enforcement
- `/modelwarden-append-extra-judge-instructions [text | + more | add more | show | clear]` — manage per-session Judge instructions (`POST /v1/hooks/session-judge-instructions`)
- `/modelwarden-status` — display plugin version, proxy reachability, key source, and fail policy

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
