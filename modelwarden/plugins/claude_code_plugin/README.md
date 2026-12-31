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
only when Claude Code sets it), so the Audit and Logs pages can tell your
terminals and machines apart. Both are shown there only and never change a
decision, and no other environment variable is read for them. Turn
`send_host_identity` off to omit both; the working directory, agent
identity/type and session are still sent. Restart running Claude Code
sessions after updating to 0.3.9.

With `send_context` on by default, it also sends an excerpt of the
conversation from the last 4 MiB of the session transcript (0.3.28). Since
0.3.30 every message of that window goes whole, a tool call's whole input
included: the plugin keeps no message count, per-message cut or total of its
own. ModelWarden's judge budget (`judge.context_token_budget`) then decides what
the judge reads; your newest message is never left out. Only a hook request
that would pass 8 MiB leaves out the oldest messages first. Before 0.3.28 the
excerpt was eight messages of 2,000 characters each, which could cut a long
request short, and before 0.3.30 other messages were cut at 32,000 characters
and tool-call input at 300. These can include your requests, Claude's replies
and the tool calls Claude made. Messages you type while Claude is working and your answers in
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
An automated relay notification banner that a terminal workspace types
into the session, such as its "New for …" line, is never your request either:
it takes none of the earlier slots, and while words of your own are within reach
it is never pinned as your newest message (0.3.20).
The same holds for the banner with the time it now carries ("08:43 · New for
…"), for its "#N from … is still waiting on you" and "was moved to" lines, for
its name ask, and for its "Your message …" delivery notices; a person's post
forwarded the same way stays your words (0.3.26).
Only the service's exact words count as such a line: anything after its fixed
end, on the same line or the next, stays your words. A post relayed from
another agent (a banner of the form `… · from NAME · …`, NAME not ending in
`(person)`) is not your words either: it is never pinned as your newest message
and takes none of the earlier slots, as ModelWarden itself reads it (0.3.29).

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
- **Call that needs confirmation:** when the approval flow is active for your
  ModelWarden license, Claude Code shows its own permission dialog with
  ModelWarden's reason. Otherwise the call is blocked, as it is for proxied
  traffic.
- **ModelWarden unreachable:** the call is blocked by default (fail-closed).
  If you turn on the `fail_open` option, the call runs unchecked instead. A
  verdict counts as unreachable after 280 seconds, or after 250 with
  `fail_open` (240 in 0.3.27 to 0.3.29), when your Judge Timeout is 30 s;
  since 0.3.30 both follow a longer Timeout (see "How long a check may
  take"). A
  message at session start warns you when the proxy can't be reached. See also
  [Offline while ModelWarden is down](#session-modes-0311).
- **Broken plugin install:** if the check itself cannot start (for example,
  its files are missing after a damaged update) or runs past its 300-second
  limit, Claude Code 2.1.295 and later block the call, with or without
  `fail_open`; reinstall the ModelWarden plugin to fix it. Older Claude Code
  versions let such a call run unchecked. The plugin's own deadline (280
  seconds, or 240 with `fail_open`) always ends first, so a slow proxy is still
  handled by the `fail_open` choice, and so is a check that starts but fails.
  On Debian and Ubuntu, where `/bin/sh` is dash, a missing hook script was
  already blocked; with Claude Code 2.1.295 and later, macOS, Fedora, Arch and
  Windows (Git Bash) block it too (0.3.27).
- **Licence warning:** when your ModelWarden licence is expiring or no longer
  valid, Claude Code shows ModelWarden's warning. One unchanged warning is
  shown at most once an hour on your computer; a changed condition shows at
  once. It never changes whether a call is allowed.

When auditing is enabled, calls selected by your audit logging settings are
recorded with provider `hook:claude-code` and your Claude Code session ID.
Recording allowed calls also requires `audit.log_allowed` to be `true`.

**Why a call needs confirmation, and what you chose.** When a call is blocked or
needs confirmation, the dialog says why: the rule that flagged it, the Judge's
call and reasoning when a Judge looked at it, and a link to the audit event. The
plugin also tells ModelWarden what happened next (the call ran, failed, or you
chose No) so the audit log can link your choice to the confirmation request.
That report carries only your session ID, the tool's name and ID, and the
outcome; it never changes a decision, never delays the tool, and is silently
skipped if ModelWarden is older or unreachable.

## Destination protection (POSIX, 0.3.25)

Before a hook collects conversation context, starts a credential helper or
opens a connection, it checks where the request would go. A configured client
credential is not permission to send it to a built-in or packaged loopback
default. Nonempty URL usernames or passwords count as credentials too, even
when no client key is configured. The same rule covers health checks and
outcome reports even when that
particular request has no Authorization header. A different loopback port does
not make an automatic address an explicit choice.

Choose your proxy with `MODELWARDEN_BASE_URL` or the plugin's `proxy_url` option,
or let a currently valid discovery file choose it. The plugin re-reads the
source and discovery metadata for each controlled send and helper operation;
an earlier successful lookup does not become continuing authority. It keeps a
saved gateway prefix, never borrows another port or treats `localhost` and an
IP address as the same origin. Loopback names, IPv4 aliases and mapped IPv6
forms are classified after URL parsing.

Controlled requests never follow HTTP redirects, and ignore ambient
`HTTP_PROXY`, `HTTPS_PROXY`, `NO_PROXY` and `NODE_USE_ENV_PROXY` settings. Your
Claude Code model route and its own networking configuration are unchanged.
The request's total HTTP deadline also covers a DNS lookup that does not
answer; a DNS failure is never evidence that Offline should be granted. This
also bounds a slow but progressing response. Callers supply their existing
budgets; an omitted, non-finite or non-positive budget defaults to the
tool-check deadline (280 seconds).

Audit links shown with verdicts remove URL userinfo, query and fragment, but
retain the gateway path so a configured prefix keeps working. Avoid secrets
in gateway path segments: that path is visible in the link. A gateway routed
through a base query or fragment may need its audit page opened separately.

Offline and On recording, including a legacy local-note end report, is
stricter: each optional POST uses only an
explicit address or currently valid discovery, including when there is no
credential. It never uses a packaged or built-in fallback, local or remote.
A failed recording attempt does not undo the local mode change.

**Retained keyless fallback:** outside effective Offline, an ordinary request
can still send call or conversation data to a fallback when no credential is
configured. A discovery-only-key user can enter that state when discovery is
missing, invalid or dead. This release names that exposure; it does not claim
to remove it. Remote download defaults also retain their existing policy;
their current ownership or DNS resolution is not proven by this guard (U1).
Standard local names such as `localhost.localdomain` and `ip6-localhost` are
classified as local. Arbitrary `/etc/hosts` aliases, the machine's own name,
or a dotted name resolving to loopback remain a U1 limit. Configure these
addresses explicitly rather than relying on a remote download default.

This protection covers the plugin's tool checks, health request, permission
hold, outcomes, session-mode requests and legacy local-note report. It does
not intercept Claude Code's native inference traffic, sign-in, saved provider
state or an arbitrary process on the machine. The plugin creates no new
catalog, provider-registration or provider-restore request. Windows retains
its existing signed-only path; this destination-policy rollout is POSIX only.

## Session modes (0.3.11)

You can switch one Claude Code session for a while. Type the command
yourself; Claude cannot run these commands, and ModelWarden blocks any tool
call that types one into a terminal.

- `/modelwarden-cc:audit [30m|8h|7d|forever]`: **Audit mode.** ModelWarden still
  checks and records every call of this session but blocks or holds none of
  them, apart from the minimum session-state/credential protection, the
  repeated-call circuit breaker and the kill switch.
- `/modelwarden-cc:heuristics-only [30m|8h|7d|forever]`: **Heuristics only.**
  ModelWarden's hard rules still block, but its judge is off for this session:
  no judge asks, no judge blocks, no judge latency, exactly as its global
  heuristics-only setting does (0.3.16).
  A call the rules only flag follows the unjudged-flag setting
  (`heuristics.unjudged_flag_action`), so it is blocked there only if that
  setting is deny.
- `/modelwarden-cc:offline [30m|8h|7d|forever]`: **Offline mode.** On Linux and macOS,
  the typed command saves private local intent for this Claude Code session
  before attempting to contact ModelWarden. Checks, health requests, outcome
  reports and permission holds are skipped while that intent remains valid.
  Each hook shows that the call is not checked, with its scope, expiry and
  the record's writer client, session and time. Native model routing is unchanged.
- `/modelwarden-cc:on`: clear this session's local Offline intent and make one
  attempt to return its proxy mode to normal. The answer distinguishes the
  local change from confirmed proxy recording.

Without a time, a mode lasts 2 hours. All three modes accept arbitrary whole
durations (`m`, `h`, `d`, `w`, `y`, or `forever` / `indefinite` / `unlimited`,
at least 1 minute and representable within `1000y`); unrepresentable values are
rejected. Expiry, a clock moving backwards,
or unsafe/corrupt local state takes the checked path. On leaves a local clear
barrier, so a late or copied old signed grant cannot silently turn Offline on
again. A fresh typed Offline command can establish new local intent.

Recording an Offline/On transition is best effort: at most one request within
a one-second budget, to an explicit address or current local discovery only.
Built-in, downloaded and packaged fallback addresses receive no transition.
Only an available key or cached helper key is used. HTTP/auth errors, timeouts,
invalid replies, missing discovery and an older proxy's 24-hour limit do not
shorten or revoke valid local intent. Unconfirmed recording does not prove the
server changed; a previous server-side Audit mode can persist until its own
expiry. The dashboard lists server modes, and its End now action changes those
server entries. Use the typed On command to clear local intent.

Claude Code's own permission prompts still apply. Offline never supplies a
native permission Allow. Windows remains signed-only: it does not create or
honor the new unsigned local store. Existing signed grants keep their original
signature format. Legacy conditional unsigned notes keep their old opt-in,
instance/reachability checks and caps; they cannot override a v2 clear barrier.

Local intent is deliberately unsigned and is stored below the discovered
ledger directory in `session-mode-local/owner-v2/claude-code`, with separate
per-session enrollment markers below `session-mode-local/owner-v2-enrollment`.
Removing a record folder does not remove that enrollment barrier. Registered
session-state paths and file-backed client/discovery/signing credentials have
a blocking rule that survives Audit. Per-pattern tiers, disabled rows and
same-name replacements cannot demote that minimum boundary. This guards evaluated tool calls,
not secrets held only in configuration fields or the process environment, and
not every same-user process: an already unchecked process or a guard evasion
can forge another session's unsigned record. The displayed writer is recorded
provenance, not cryptographic proof. Remote or container roots that the proxy
has not registered do not gain filesystem protection from this feature.

Directory handling uses shell syntax and the guard's registered home and paths.
Known directory changes resolve against those paths; an unresolved relative
write that names protected state fails closed. Entering the registered state
tree is refused even without a write. Literal relative entries and writes
containing the reserved state components are refused too, without trusting a
reported cwd. Ancestors such as the home directory and `/`
remain allowed. Registration includes the given
path and its canonical form. Evaluation does not look up arbitrary new symlinks,
so an unregistered alias, a name computed from variables or commands, or an
abbreviated glob spread over separate calls can evade this literal tripwire.
Outside Audit, the judge's ModelWarden-tampering rule is a second layer.
A wrapper's folder option is checked as a folder, but an analysed child's
relative paths still use the session folder until shared command facts carry
the wrapper's folder. The plain `cd` form is checked against its new base.
Fully disabled safety and a session already in Offline still skip evaluation;
protecting configuration that controls those switches is a separate boundary.
If startup cannot register the local paths, the proxy emits a warning instead
of silently implying that this filesystem guard is available.

## Install

Requires Claude Code with plugin support, `sh`, and Node.js 18 or newer on
`PATH`. Your ModelWarden proxy must be running.

1. Download `modelwarden-cc.zip` from the ModelWarden
   dashboard: **Integrations → Plugins**.
2. Unzip it to a folder you will keep, for example
   `~/.local/share/modelwarden-cc`.
3. Add the folder as a plugin marketplace and install the plugin:

   ```sh
   claude plugin marketplace add ~/.local/share/modelwarden-cc
   claude plugin install modelwarden-cc@modelwarden-cc-local
   ```

4. Start a new Claude Code session.

Claude Code only downloads plugin archives over HTTPS from non-local
addresses, so it cannot install this plugin directly from the proxy. Use the
downloaded folder as shown above.

## Check that it is working

Open `/plugin` in Claude Code and confirm that
`modelwarden-cc@modelwarden-cc-local` is enabled. Keep your usual Claude model.
Ask for one harmless tool call, such as printing the working directory, then
find the matching event on ModelWarden's **Audit** page. This benign-call check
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

Start a new Claude Code session and repeat the verification above. Sessions
that were already running keep the previous version's hooks until they
restart or run `/reload-plugins`, so restart them too. These commands and the
installation commands work in fish, Bash and Zsh.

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

## Programs this session starts (0.3.31)

At each session start, resume, clear and compact, the plugin adds one fixed
line, `export MODELWARDEN_LAUNCHED_BY=claude-code`, to the environment file
Claude Code gives its SessionStart hooks (`CLAUDE_ENV_FILE`). Claude Code
applies that file before each Bash command, so every program Claude starts
through Bash inherits the variable, another agent included (`claude -p`,
`pi -p`, `codex exec`). The ModelWarden pi plugin treats a pi that inherited it
and is not interactive as a subagent: its user-role messages are labelled as
the parent agent's. This plugin never reads the variable, so it changes nothing
else here: the session, agent identity and Offline stay the session's own.
Nothing is written when Claude Code gives no such file, and a program started
outside Claude's Bash tool is not marked.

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

## Shell hook input size

The hook estimates how much input it can safely parse from available memory.
Set `MODELWARDEN_MAX_STDIN_BYTES` to a positive integer to use a smaller
limit. The hook counts UTF-8 bytes. Exceeding the limit invokes the configured
failure policy. It never sends a truncated command for approval.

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
| `fail_open` | off | Let tool calls run unchecked while ModelWarden is unreachable; a broken plugin install still blocks calls |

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

### How long a check may take

Since 0.3.30 the wait follows your proxy's Judge Timeout; nothing needs
raising by hand. The proxy tells the plugin how long it may take on one call
(`hook_budget_ms`, twice the Timeout plus 90 seconds and at least 240), at
session start and with every verdict. The plugin keeps the latest value for
the session in a private file in its data folder (`hook-budget/`, files of
sessions idle for 7 days are removed).
- **The wait** is 280 seconds (250 with `fail_open`) plus however much that
  time exceeds 240 seconds: 830 seconds at a Timeout of 350. It is never less
  than the 280 (or 250), and at most 3,590 seconds.
- **Each request says how long the plugin will wait** (`client_deadline_ms`),
  so the proxy answers before then. When a call cannot be judged in time, it
  is denied with the reason; it never runs unchecked.
- **The hook's own timeout** in `hooks/hooks.json` is 3,600 seconds (it was
  300 before 0.3.30), so the plugin always answers first. Claude Code
  2.1.331 was measured to honour it.
- **The confirmation hook** (PermissionRequest) keeps its 600 seconds. Its
  wait is the confirmation's own, at most 540 seconds plus grace.

## Rolling out to an organisation

To make the plugin mandatory on every developer machine, run one ModelWarden
proxy per device and deliver the plugin through Claude Code managed settings.
See `docs/claude-code-enterprise.md` in the ModelWarden distribution for a
tested managed-settings template, key-helper recipes and what developers can
and cannot turn off.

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
