# ModelWarden for Mistral Vibe

This native Vibe plugin uses Agent Plugins 1.0 to send each tool call to
the local ModelWarden proxy before Vibe runs it. If
ModelWarden blocks the call, Vibe refuses it and the model reads
ModelWarden's reason. If ModelWarden has no objection, Vibe's own approval
rules still apply as usual. The plugin never approves anything itself.

Vibe's own model traffic is not touched. Only the hook payload goes to
ModelWarden.

## Requirements

- Mistral Vibe with native plugin hooks. The integration was tested on
  3.0.4. The strict hook loaders in 3.2.7 and 3.2.9 also accept all three
  entries in `ai.mistral.vibe/hooks.toml`.
- Linux or macOS (the supported platforms; see [Not covered](#not-covered) for
  native Windows).
- Node.js 18 or later on `PATH` (the hook has no dependencies).
- A running ModelWarden proxy. The hook calls `POST /v1/hooks/tool-call` and
  `POST /v1/hooks/tool-outcome`.

## Install

Copy this folder, unchanged, into a Vibe plugins folder:

| Scope | Folder |
|---|---|
| Every project (user) | `$VIBE_HOME/plugins/modelwarden-vibe/` (`VIBE_HOME` defaults to `~/.vibe`) |
| One project | `<project>/.vibe/plugins/modelwarden-vibe/` (only for a trusted folder) |

Then run `/reload` in Vibe, or start a new session. A running session keeps
the plugin copy it started with.

To update, copy the new folder over the old one. Don't delete the installed
folder first: ModelWarden blocks that, because it switches the plugin off.

Layout:

```
modelwarden-vibe/
  plugin.json                  manifest, with the "ai.mistral.vibe" extension (needed for hooks)
  ai.mistral.vibe/hooks.toml   pre_tool and post_tool hooks
  hooks/vibe-hook.mjs          the hook
tests/vibe-hook.test.mjs       tests, outside the installed folder
```

The hooks run `node "$PLUGIN_ROOT/hooks/vibe-hook.mjs" pre_tool|post_tool`.
Vibe runs a plugin hook as a shell line in the session's copy of the plugin,
with `PLUGIN_ROOT` set to that copy. `hooks.toml` relies on that: the commands
need a shell that expands `$PLUGIN_ROOT` (there is no `${PLUGIN_ROOT}`
placeholder substitution for hooks, only for MCP servers), and the hook itself
needs Node.js. **Linux and macOS are the supported platforms** (this plugin is
version 0.1.3). On native Windows the hooks only work through Git Bash, which
does expand `$PLUGIN_ROOT`; see [Not covered](#not-covered).

A ModelWarden proxy build that ships the distribution route also serves this
folder as a static, credential-free archive: `GET /routing/vibe-plugin.zip`
(public, no authentication) returns a zip containing exactly `plugin.json`,
`ai.mistral.vibe/hooks.toml` and `hooks/vibe-hook.mjs`, byte-identical to this
source tree. The archive is static: no live operator configuration,
credentials or configured listener address are interpolated into it — the
hook's canonical static defaults (its built-in local fallback address) ship
unchanged. Whether that route exists depends on the proxy build and its
release; this README does not activate it or promise live availability.

## Settings (environment variables)

Vibe passes its own environment to hooks, so set these where you start Vibe.

| Variable | Meaning |
|---|---|
| `MODELWARDEN_BASE_URL` | Proxy address, for example `http://127.0.0.1:3758`. A trailing `/v1` is accepted. |
| `MODELWARDEN_CLIENT_API_KEY` | Client key for a proxy that requires one. It is sent only as `Authorization: Bearer`, and never printed or logged. |
| `MODELWARDEN_DISCOVERY_FILE` | Overrides the discovery file location (below). |
| `MODELWARDEN_FAIL_OPEN` | `1` (or `true`, `yes`, `on`): let a call run when ModelWarden **cannot** check it. Off by default. |
| `MODELWARDEN_SEND_CONTEXT` | Set to `0` (or `false`, `no`, `off`) to stop sending recent user/assistant messages from Vibe's unified session store to the judge. On by default. Only `message` text blocks are read; reasoning, tool outputs, notices, and `transcript_path` are never sent. |
| `MODELWARDEN_SEND_HOST_IDENTITY` | Set to `0` (or `false`, `no`, `off`) to omit hostname (`host`) and `project_dir` from hook payloads. On by default. |
| `MODELWARDEN_PARENT_SESSION` | Optional host-set parent session id. Used only when the hook payload has no native `parent_session_id` (absent or null), the value passes the same session-id rule as the payload (ASCII printable, no whitespace, 1–256 chars, not the session's own id), AND the session's own id passes the agent-label rule (1–128 chars of `A-Za-z0-9._-`); if the child id fails that label rule the whole env fallback is ignored — unlike a valid native parent, where `agent_id` is simply omitted. The call is then reported under the env parent with the session's own id as `agent_id`. See "Subagents" below for what this does and does not grant. |

Subagents: a subagent's calls are reported under its **direct** parent's session, so the audit and dashboard show them with the parent; the subagent's own id appears as the audit's agent id. A grandchild maps to its direct parent, not the root, because Vibe's hook input has no root id. The parent comes from the payload's top-level `parent_session_id`; when that is absent or null, a host launcher can set `MODELWARDEN_PARENT_SESSION` instead, under the validity rules in the settings table. This changes only the attribution ModelWarden sees: audit and outcome rows group under the parent session, and session-keyed policy (denial streaks, holds, digests) may operate under the parent session. It does not authenticate the parent, and it is not an authorization grant — it grants no new mode and no new permission. It also does not change native Vibe metadata, which may remain `parent = null`; no live grouping is active until the plugin is installed and the proxy audit shows it.

How the hook finds the proxy:

1. `MODELWARDEN_BASE_URL`, if set.
2. Otherwise, the running proxy's discovery file, `client.json`:
   `$XDG_CONFIG_HOME/modelwarden/` or `~/.config/modelwarden/` on Linux,
   `~/Library/Application Support/modelwarden/` on macOS, and
   `%APPDATA%\modelwarden\` on Windows. The file is used only if it belongs
   to you, no one else can write it, and its proxy process is running. Its
   client key (inline, or a private key file) is sent only to the address that
   file names.
3. Otherwise, `http://127.0.0.1:3758`.

## What happens to a tool call

| ModelWarden answer | What Vibe does |
|---|---|
| `none` (no objection) | Nothing is printed. Vibe's own approval prompt and permissions still apply. |
| `deny` | Refused. The model reads "Blocked by ModelWarden: …", with an audit link when the proxy sends one. |
| `ask` | Refused with a clear reason. Vibe has no dialog the hook could open (see below). |
| No answer, an error, an unreadable answer, or bad hook input | Refused ("fail-closed"), unless `MODELWARDEN_FAIL_OPEN` is set. |

`MODELWARDEN_FAIL_OPEN` only covers the last row. A `deny` or `ask` from
ModelWarden is always refused. When it lets a call through, the hook writes
one warning line to stderr. Vibe does not show a hook's stderr when the hook
succeeds, so that line is for logs only.

The pre_tool hook uses `strict = true` and a 3600 s timeout (600 s before
0.1.2). Vibe 3.0.4 honored that timeout in testing. The hook's own deadline,
counted from its start, is 560 s when your Judge Timeout is 30: ModelWarden's
240 s evaluation budget, plus a 300 s approval hold, plus a margin. A longer
Timeout lengthens it by however much ModelWarden's time for a call (twice the
Timeout plus 90 s, which the proxy sends with each verdict as
`hook_budget_ms`) exceeds 240 s, up to 3,590 s. The hook keeps that value per
session in `$PLUGIN_DATA/hook-budget/` (one small 0600 file per session,
removed after 7 idle days), and each request tells the proxy what is left of
the deadline (`client_deadline_ms`), so the check ends before it. If the hook
crashes or Vibe's timeout fires anyway, strict mode makes Vibe refuse the
call.

After a call runs, `post_tool` reports `ran` (Vibe success) or `failed`
(Vibe failure) to `/v1/hooks/tool-outcome`. By default it sends identifiers,
the tool name and the outcome. It sends no tool input or output, leaves the
result unchanged and gives up silently after 2 seconds.

If the proxy enables output inspection, the hook also sends up to 512 KiB
of output and error text as `tool_result`. A clean result passes through.
On a redaction or block, the hook asks Vibe to replace the original output
with the redacted text or the block reason. For larger results, the hook
sends no output. It blocks the result under fail-closed policy and otherwise
reports just the outcome. A crash or host timeout can leave the original
output visible because the plugin sets `strict = false` on `post_tool`.

## Tool names sent to ModelWarden

Vibe's hooks see qualified names and author-style arguments. ModelWarden gets
the name and argument shape the model used:

| Vibe hook payload | Sent to ModelWarden |
|---|---|
| `file_system.bash {command, timeout}` | `bash {command, timeout_seconds}` |
| `file_system.read_file {file_path, offset, limit}` | `read_file {path, offset, limit}` |
| `file_system.write_file {file_path, content}` | `write_file {path, content}` |
| `file_system.edit {…}` | `edit {…}` (unchanged) |
| `process.start {command, cwd, env}` | `process_start {…}` (unchanged) |
| other built-ins (`process.output`, `skill.read`, `agents.spawn`, …) | the model's name (`process_output`, `skill`, `agents_spawn`, …), arguments unchanged |
| `mcp_<server>.<tool>` | `mcp__<server>__<tool>`, arguments unchanged |
| any other `<group>.<tool>` (plugin, connector, `ui.ask_user_question`) | `<tool>`, arguments unchanged |

MCP tools: Vibe 3.0.4 gives MCP tools no direct name. The model calls them as
`tools.mcp_<server>.<tool>(…)` inside `run_typescript`. The hook sends them in
ModelWarden's MCP form. That keeps the server name, and an MCP tool named
`bash` is never mistaken for Vibe's built-in `bash`.

The call's `cwd` (the session folder) is sent too. A call ID that ModelWarden
would reject is left out, and the proxy then derives one.

## Not covered

- **No confirmation dialog in Vibe.** A Vibe hook can only allow or refuse.
  The proxy holds a Vibe ask on the ModelWarden Approvals page (up to its
  300 s hold) and answers once it is decided or expires, as it does for
  Codex, OpenCode and pi (`crates/proxy/src/hook_gateway/mod.rs`,
  `hold_budget_secs`, since 2026-10-31). The 560 s built-in deadline is sized
  for that. An `ask` that still reaches the hook (from an older proxy, or
  without an active approval flow) is refused.
- **Session modes.** The plugin uses `pre_tool`, `post_tool` and
  `post_agent`. Vibe 3.2.7 also defines hooks such as `pre_agent`,
  `pre_llm` and `post_llm`. The plugin does not use them. It has no trusted
  command hook to start Audit, Heuristics-only or Offline from Vibe.
  A signed-in operator can select **End now** on the dashboard's Sessions
  page to restore normal checks.
- **Judge context.** The `pre_tool` payload carries Vibe's `transcript_path`. The plugin reads user and assistant messages from Vibe's session store and sends them as context for the tool decision. See `MODELWARDEN_SEND_CONTEXT` above to turn this off.
- **Dedupe is not active.** The proxy skips a call that its own model-route
  path already evaluated only for `codex`, `opencode`, `pi` and `zcode`. A
  Vibe session that also uses a ModelWarden model route has such calls
  evaluated (and audited) twice.
- Vibe checks a signed Offline grant for its session before sending a tool
  call. Set `MODELWARDEN_HOLD_SECS` to a positive integer to request an
  approval wait in seconds. Use the Vibe connection settings above for the
  proxy address and client key. Vibe has no session-start licence warning.
- `post_tool` never reports `denied`. Vibe does not run post_tool for a call
  that did not run (refused by a hook, refused by the user, or cancelled).
- Subagents inherit these hooks. Their calls are reported under the direct
  parent's session (native `parent_session_id`, or `MODELWARDEN_PARENT_SESSION`
  when the payload carries none), with the subagent's own id as `agent_id`;
  with no parent at all, under the subagent's own session ID.
- Native Windows: hooks run in Git Bash if it is installed, otherwise
  PowerShell. PowerShell does not expand `$PLUGIN_ROOT`, so the hook cannot
  start, and strict mode refuses every call. Linux and macOS are the supported
  platforms; Windows has not been tested.

## Tests

```
node --test plugins/vibe_plugin/tests/vibe-hook.test.mjs
```

The tests start a fake proxy on `127.0.0.1:0` and give every hook process a
clean environment that points at it, so the tests never reach a real proxy.
