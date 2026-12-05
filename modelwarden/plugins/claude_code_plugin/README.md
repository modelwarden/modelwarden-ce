# ModelWarden for Claude Code

This plugin checks every tool call Claude Code is about to run with your local
ModelWarden proxy. Before Claude Code runs a command, edits a file or calls an
MCP tool, the plugin sends that call to ModelWarden. ModelWarden applies the same
checks it uses for proxied traffic: heuristics, the default review policy, the
judge (if configured) and arbitration.

**Use your ordinary Claude Code model and sign-in.** This is tool-call hooks
mode; you do not select a ModelWarden model or route to activate it. Install and
enable the plugin, then start a fresh Claude Code session.

Claude Code's own model traffic is not routed through ModelWarden, and its
sign-in is not touched. That includes Claude.ai subscription logins, which must
stay inside Claude Code. The plugin sends ModelWarden the tool name and input,
session and call IDs, working directory, and agent identity/type and permission
mode when available. With `send_host_identity` on by default (0.3.9), it also
sends this computer's host name as the operating system reports it (`host`)
and Claude Code's project folder (`project_dir`, from `CLAUDE_PROJECT_DIR`,
only when Claude Code sets it), for local audit logs to tell your
terminals and machines apart. Both are shown there only and never change a
decision, and no other environment variable is read for them. Turn
`send_host_identity` off to omit both; the working directory, agent
identity/type and session are still sent. Restart running Claude Code
sessions after updating to 0.3.9.

With `send_context` on by default, it also sends an excerpt
of up to eight conversation messages, each clipped to 2,000 characters plus an
ellipsis. These can include your requests, Claude's replies and short tool-call
input summaries. Messages you type while Claude is working and your answers in
Claude Code's question dialog count as your requests too (0.3.6). Messages from
other sessions, subagents and task notifications never do. Your requests
outlive that window (0.3.8): up to three earlier requests come first, so a
newer instruction is not lost behind a run of tool calls. Up to two messages you
typed that Claude Code has not shown Claude yet come last, marked as such, so
the judge sees what you said even before the agent does. When a long turn
pushes all of your words out of the window, your newest message is searched
for further back before Claude Code's own record of the turn's opening prompt
is used, because that record never holds a message typed mid-turn; a bare
slash command such as `/compact` never counts as your request (0.3.10).
This excerpt always holds your newest request, so the plugin declares that to
ModelWarden and the judge is told which message is your newest one (0.3.18).
A notice that a terminal workspace types into the session, such as Workspace's
"[Workspace Notice] New for …" line, is never your request either: it takes none of
the earlier slots, and while words of your own are within reach it is never
pinned as your newest message (0.3.20).

Each hook has a name that Claude Code shows while it runs, such as "ModelWarden:
checking this tool call" (0.3.21). The permission hook has none: it keeps running
while Claude Code asks you, and a name would take the place of Claude Code's own
highlighted question (0.3.22).

Tools that only act on Claude Code itself skip ModelWarden entirely (0.3.7):
timers (`ScheduleWakeup`, `Cron*`), the to-do list (`TodoWrite`, `TaskCreate`,
`TaskUpdate`, `TaskList`, `TaskGet`), questions to you (`AskUserQuestion`),
plan mode, `ToolSearch`, `ListAgents` and notifications. They have no file,
process or network effect, so a proxy restart or a judge never blocks them.
The list is fixed in the plugin.

Tool-result blocks, command-output entries and the transcript path are not
sent. Slash commands and `!` shell commands appear only as what you typed,
never their output. ModelWarden redacts secrets before this context reaches
the judge. Set `send_context` to off to omit the conversation excerpt; the
tool call and its identifying fields are still needed for the check.

[Install](#install) · [Verify](#check-that-it-is-working) ·
[Update](#update) · [Disable or uninstall](#disable-or-uninstall) ·
[Settings](#settings)

## What you see

- **Allowed call:** nothing changes. Claude Code's normal permission prompts
  still apply; the plugin never auto-approves anything.
- **Blocked call:** Claude Code refuses the call, showing ModelWarden's reason.
  Claude sees the reason and continues without running it.
- **Call that needs confirmation:** this Free build blocks the call.
  Native Claude Code permissions still apply when ModelWarden has no objection.
- **ModelWarden unreachable:** the call is blocked by default (fail-closed).
  If you turn on the `fail_open` option, the call runs unchecked instead. A
  message at session start warns you when the proxy can't be reached. See also
  [Offline while ModelWarden is down](#session-modes-0311).

When auditing is enabled, calls selected by your audit logging settings are
recorded with provider `hook:claude-code` and your Claude Code session ID.
Recording allowed calls also requires `audit.log_allowed` to be `true`.

**Why a call is blocked.** The refusal names the rule or Judge reason and
links to the evaluation's audit event when one exists.

The existing terminal hooks send best-effort reports containing the session
ID, tool name and ID, and ran/failed/denied outcome. They do not delay or
change the tool. Free acknowledges valid reports with `recorded: false`;
this is not a stored execution outcome or an audit link to a user choice.
Tool input and output are not sent by those reports.

## Session modes (0.3.11)

You can switch one Claude Code session for a while. Type the command
yourself; Claude cannot run these commands, and ModelWarden blocks any tool
call that types one into a terminal.

- `/modelwarden-cc:audit [30m|2h|8h|24h]`: **Audit mode.** ModelWarden still
  checks and records every call of this session but blocks none of
  them, exactly as its global audit-only setting does. The kill switch still
  works.
- `/modelwarden-cc:heuristics-only [30m|2h|8h|24h]`: **Heuristics only.**
  ModelWarden's hard rules still block, but its judge is off for this session:
  no judge asks, no judge blocks, no judge latency, exactly as its global
  heuristics-only setting does (0.3.16).
  A call the rules only flag follows the unjudged-flag setting
  (`heuristics.unjudged_flag_action`), so it is blocked there only if that
  setting is deny.
- `/modelwarden-cc:offline [30m|2h|8h|24h]`: **Offline mode.** The plugin
  skips ModelWarden entirely for this session, as if it were not installed: no
  check, no record, no dependency on the proxy.
- `/modelwarden-cc:on`: back to normal.

Without a time, a mode lasts 2 hours; at most 24 hours. When it ends,
ModelWarden checks the session again. The command's answer shows when it ends,
and you can inspect or end active modes via `/modelwarden-cc:status` and `/modelwarden-cc:on`.
Claude Code's own permission prompts still apply in every mode. Offline mode
needs ModelWarden on the same computer: the plugin checks a signed entry in
ModelWarden's local session-mode ledger on every call.

**Offline while ModelWarden is down (0.3.23, off by default).** Normally
`/modelwarden-cc:offline` needs ModelWarden to answer, so while it is down
every call stays blocked. When ModelWarden's local policy allows it, typing the
command while ModelWarden cannot be reached (the connection is refused, or no
connection is made in time) writes a private note for this session instead,
and the command's answer says the session now runs without ModelWarden checks.
Tool calls run while ModelWarden stays unreachable, each with a line in the
transcript saying so. The note ends at the first answer from ModelWarden, which
is told about it, or when its time runs out; it is limited by ModelWarden's
maximum mode length and by 24 hours. Any other failure (an error answer, a name
that cannot be looked up, a connection that breaks) blocks as before. Only a
command you type can write the note, and only on Linux and macOS for now.

## Install

Requires Claude Code with plugin support, `sh`, and Node.js 18 or newer on
`PATH`. Your ModelWarden proxy must be running.

1. Add `./modelwarden/plugins/claude_code_plugin` from this repository as a
   local plugin marketplace and install the plugin (or copy it to a durable
   directory such as `~/.local/share/modelwarden-cc` first):

   ```sh
   claude plugin marketplace add /absolute/path/to/modelwarden/plugins/claude_code_plugin
   claude plugin install modelwarden-cc@modelwarden-cc-local
   ```

2. Start a new Claude Code session.

## Check that it is working

Open `/plugin` in Claude Code and confirm that
`modelwarden-cc@modelwarden-cc-local` is enabled. Keep your usual Claude model.
Ask for one harmless tool call, such as printing the working directory, then
find the matching event in your local ModelWarden audit log. This benign-call check
requires both `audit.enabled` and `audit.log_allowed` set to `true` to record
allowed calls. Look under provider
`hook:claude-code`. Match the session ID, tool and time to the call you just
made. An installed-plugin entry or proxy health response alone does not show
that a tool call was checked.

If there is no matching event, check those logging settings first: a missing
benign-call entry can mean auditing or allowed-call logging is off, rather
than failed protection. Then check that the plugin is enabled in the new
session and that its selected proxy address is correct. If Claude shows an
unreachable-proxy message, restore that connection before expecting checked
calls to proceed; the default is fail-closed.

## Update

Download the newer zip and extract it over the same retained marketplace
folder. Refresh that marketplace and update the installed plugin:

```sh
claude plugin marketplace update modelwarden-cc-local
claude plugin update modelwarden-cc@modelwarden-cc-local
```

Start a new Claude Code session and repeat the verification above. These
commands and the installation commands work in fish, Bash and Zsh.

## Disable or uninstall

To stop the plugin's tool checks while retaining it for later, disable it in
Claude Code's `/plugin` menu and start a new session. Your ordinary Claude
model connection remains available. An organisation's managed settings may
require the plugin to remain enabled; in that case its administrator controls
this choice.

For full removal from a personal installation:

```sh
claude plugin uninstall modelwarden-cc@modelwarden-cc-local
claude plugin marketplace remove modelwarden-cc-local
```

Start a new session. You can then delete the unzipped marketplace folder.
Removing this plugin does not remove Claude Code's own account or change
ModelWarden's provider credentials.

## Using Claude Code and Codex on the same computer

The Claude Code plugin is `modelwarden-cc@modelwarden-cc-local`. Install
`modelwarden-codex` separately for Codex. Each host has its own plugin identity.

If Codex imports your Claude Code plugins, this package has no Codex hooks, MCP
servers or skills. Its Codex manifest points to the empty hook document
`hooks/codex-hooks.json`; Claude Code continues using its own `hooks/hooks.json`.
The launcher and direct JavaScript entrypoints also exit silently when Codex
identifies this plugin as the current hook through matching code and data
directories, before reading input, running a key helper, or contacting the
proxy. Missing or different data markers retain Claude's fail-closed policy.
Claude Code keeps its normal enforcement when launched from a Codex terminal,
including when both applications load the same plugin code directory.

## Settings

On the computer that runs ModelWarden, the plugin needs no settings. The
running proxy publishes an owner-only discovery file, `client.json`, next to
its `config.json`. It records the address the proxy listens on and where its
client key is kept. The plugin reads that file before each call, and ignores
it when the proxy that wrote it is no longer running or when another user
could have written it.

Change these in Claude Code with `/plugin` (or `/config`) only when you need
them:

| Option | Default | Meaning |
|---|---|---|
| `proxy_url` | empty (found automatically) | Address of a proxy that is not on this computer |
| `client_api_key` | empty | A fixed client key; stored in the system keychain |
| `client_key_helper` | empty | A command that prints a short-lived client key on its first output line |
| `client_key_helper_ttl_seconds` | 300 | How long a helper key is reused; 0 runs the helper for every call |
| `send_context` | on | Send the last few conversation messages (no tool output) so the judge knows what you asked for |
| `send_host_identity` | on | Send this computer's host name and Claude Code's project folder, so Audit and Logs can tell your terminals and machines apart |
| `fail_open` | off | Let tool calls run unchecked while ModelWarden is unreachable |

**Address**, first match wins: `MODELWARDEN_BASE_URL`, then `proxy_url`,
then the running proxy's discovery file, then the address of the proxy you
downloaded the plugin from (`hooks/defaults.json`), then
`http://127.0.0.1:3758`.

**Client key**, first match wins: `MODELWARDEN_CLIENT_API_KEY`, then
`client_api_key`, then `client_key_helper`, then the key the discovery file
points to. The discovery key is only sent when the address also came from the
discovery file, so it never goes to another server.

**Key helper:** the helper runs through `sh -c` (`cmd /c` on Windows) with a
10-second limit. Its key is cached in the plugin's data folder (owner-only)
for `client_key_helper_ttl_seconds`. If the proxy rejects a helper key, the
plugin drops the cache, runs the helper once more and retries. A helper that
fails, prints nothing or times out is treated like an unreachable proxy.

Where the proxy writes its discovery file, and how to turn it off, is set in
the proxy's configuration under `proxy.client_discovery` (`enabled`, `path`).
Set `MODELWARDEN_DISCOVERY_FILE` to make the plugin read a file elsewhere.

The plugin waits up to 280 seconds for a verdict, and its hook times out
after 300 seconds. If your proxy's judge can take longer (per-request timeout
× judge turns × retries), raise the `timeout` in `hooks/hooks.json` and
`PRE_TOOL_USE_HTTP_TIMEOUT_MS` in `hooks/common.mjs` together.

## Rolling out to an organisation

Run one ModelWarden proxy per device and install the downloaded marketplace
for each developer using the installation steps above. Organisations that
manage Claude Code settings centrally can distribute the same plugin through
those host settings. Configure the address and client key for each device,
restart Claude Code and verify a harmless checked tool call as described
above. The limits below still apply; installing the plugin alone does not
prevent someone with control of the machine from changing it or stopping the proxy.

## Limits

- This is a check inside your own Claude Code, not a sandbox. It cannot undo
  a command's effects, and a process started by an allowed command is not
  checked separately.
- Because model traffic doesn't pass through ModelWarden, this mode does not
  scan prompts or model output. Routing, failover and rate limits don't apply.
- An agent could try to disable the plugin. ModelWarden's heuristics block
  edits that weaken Claude Code's permission settings. Organizations can
  force-enable the plugin through Claude Code managed settings; a
  force-enabled plugin keeps checking calls even when a developer sets
  `disableAllHooks` or disables the plugin in their own settings.
- Someone with a shell on the machine can still redirect or edit the plugin
  (for example with `MODELWARDEN_BASE_URL`) or stop the proxy; stopping it
  blocks every tool call while the plugin is fail-closed.
- Supported on Linux and macOS.
