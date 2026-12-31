# modelwarden-pi — ModelWarden checks and models in pi, automatically

A pi extension the ModelWarden dashboard serves from its **Routing** page. Save the
download into pi's extension directory and **ModelWarden checks every tool call pi
makes before it runs, whichever provider pi uses** — the same check the Claude Code
and OpenCode plugins make. It also gives pi a `modelwarden` provider that tracks your
proxy's model catalog automatically, and attaches the current pi session ID as
`x-modelwarden-session` to ModelWarden requests, giving Smart Judge learning the
explicit conversation identity it requires.

**Tool-call checks need no setup.** On any provider, pi sends each tool call to
ModelWarden first and runs it only if ModelWarden lets it through (see
[Tool-call checks](#tool-call-checks)). **Select a route under `modelwarden` in
`/model`** to send the model traffic itself through ModelWarden too. A model
appearing in the catalog is available for selection; it is not necessarily the model
your current pi conversation is using. Selecting another pi provider keeps that
provider's own connection for the model traffic; its tool calls are still checked.

**Safety model (the short version):** the extension changes pi-side configuration
only. It never creates, edits, deletes, or reorders ModelWarden routes, providers,
credentials, or model definitions. A dead proxy never breaks pi startup: the
persisted catalog snapshot is the offline fallback, and there is no hardcoded model
list to drift. While the proxy is down, tool calls are blocked (fail-closed) unless
you set `MODELWARDEN_FAIL_OPEN`. Other providers' model requests are never touched,
and no secret is embedded in the file.

## Install

Current support targets the official `@earendil-works/pi-coding-agent` package
(verified with `pi` 1.3.0–1.11.0, and the catalog also with 0.86.1) **and
`pi-bolt`** (the native compiled Pi runtime sharing `~/.pi/agent/extensions/`
and `$PI_CODING_AGENT_DIR`, verified with Pi-Bolt 1.7.2 / Pi 1.11.0). The Node
`pi` release requires Node.js 22.19 or newer. Tool-call checks need pi's
`tool_call` extension event, which can block a call; older pi versions and
legacy package scopes have not been verified.

1. Dashboard → **Integrations → Plugins** (also available on **Routing**) →
   download `modelwarden-pi.ts`.
2. Create the extension directory and save the file at the documented global
   extension path (shared by both `pi` and `pi-bolt`; override with
   `PI_CODING_AGENT_DIR` or `--agent-dir`):

   ```sh
   mkdir -p ~/.pi/agent/extensions
   mv modelwarden-pi.ts ~/.pi/agent/extensions/modelwarden-pi.ts
   ```
   This drop-in file coexists cleanly alongside sibling extensions in
   `~/.pi/agent/extensions/` (such as `sibling-hook.js` or other hook/activity
   extensions) without modifying `settings.json` or other extensions.
3. If `~/.pi/agent/models.json` already defines a `modelwarden` provider,
   remove duplicate static `models` entries so the extension owns the dynamic
   catalog. You may keep intentional `modelOverrides`; pi applies those after
   the extension's models.
4. If your proxy requires a client key, provide `MODELWARDEN_API_KEY` to pi (or
   `pi-bolt`) as described under [Address and key](#address-and-key).
5. Run `/reload` after replacing the file, or restart `pi` / `pi-bolt` for a
   clean startup check. `pi --list-models modelwarden` (or
   `pi-bolt --list-models modelwarden`) lists discovered routes. If you use
   `pi-bolt compile` to compile installed extensions into the `pi-bolt` binary,
   re-run `pi-bolt compile` after updating `modelwarden-pi.ts` (until recompiled,
   `pi-bolt` automatically loads the changed file from disk). In pi or pi-bolt,
   use `/model` and **select a route under `modelwarden`**. Run
   `/modelwarden-refresh` whenever you want to fetch the catalog again.

## Check that it is working

`/modelwarden-status` shows what the extension is doing, one line each:

- `plugin:` the installed version;
- `proxy:` whether ModelWarden answers at the extension's address;
- `client key:` where the key comes from (never the key), or `not needed`;
- `if unreachable:` `block`, or `allow` when `MODELWARDEN_FAIL_OPEN` is set;
- `routes:` how many routes the picker has, and when they were refreshed;
- `tool-call checks:` on, for every provider.

Ask pi, on any provider, to perform one harmless tool call, such as printing the
working directory. For this check, ModelWarden must have safety checking enabled
and both `audit.enabled` and `audit.log_allowed` set to `true` to record allowed
calls. Find the corresponding entry on its **Audit** page (client `pi`, provider
`hook:pi`) and match the time, tool and session. On a `modelwarden` route the call
is checked once, while it streams, and the entry shows that route instead. Catalog
discovery and a successful chat reply do not by themselves prove that a tool call
was evaluated.

## Tool-call checks

pi runs every extension's `tool_call` handler before a tool runs, and a handler can
block the call. This plugin's handler sends each call (tool name, input, pi's
session ID and call ID, the working directory, and the host name, the project
folder and the session name unless `MODELWARDEN_SEND_HOST_IDENTITY=0`) to
ModelWarden's `POST /v1/hooks/tool-call`:

- **Allowed:** the call runs under pi's own rules.
- **Blocked:** pi does not run it, and the model reads `Blocked by ModelWarden:
  <reason> (details: <audit link>)` as the tool's result.
- **Needs confirmation:** as in Claude Code, pi shows its own dialog
  ("ModelWarden asks before this tool call", with the reason, the rule, the Judge's
  call and a link to the audit event) and ModelWarden lists the same call on its
  **Approvals** page; **the first answer wins.** Yes in pi runs the call and No
  blocks it, and ModelWarden records your answer; a decision on the dashboard closes
  the dialog. No answer before the hold expires, or a dialog or hold that fails,
  blocks the call, whatever `MODELWARDEN_FAIL_OPEN` says; the model is then told
  that the call cannot be approved later, so it does not retry it. Without pi's UI (print
  mode), ModelWarden holds the call on the Approvals page alone and answers once you
  decide or the hold expires; after 15 s pi prints a notice naming that page. A check
  may take up to 600 s in all when your Judge Timeout is 30: 240 s for the Judge,
  up to 300 s for the hold (the proxy's hold for pi), and 60 s to spare. With a
  longer Timeout the Judge's part is ModelWarden's time for a call (twice the
  Timeout plus 90 s, which the proxy reports with each verdict and on `/health`),
  up to 3,590 s in all; each check tells the proxy that deadline. To make holds expire sooner, set
  `MODELWARDEN_HOLD_SECS` (10–540 s; the same setting as the Claude Code plugin).
  pi then sends it to the proxy, which holds the call no longer than that, and pi's
  own confirmation dialog uses it too. Unset, the proxy's own hold applies.
- **ModelWarden unreachable, a rejected key, an error or no answer in that time:**
  the call is blocked (fail-closed). Launch pi with `MODELWARDEN_FAIL_OPEN=1` to let
  such calls run instead; a notice says so each time. A licence refusal always
  blocks, whatever this setting, and its sentence reaches the model unchanged.
- **You stop the turn while a check is pending:** the call does not run.

Calls a tool makes itself (for example a codemode script) are checked the same way.
pi's offline mode (`PI_OFFLINE`) stops only the catalog refresh; tool calls are
still sent to the local proxy. A call on a `modelwarden` route was already checked
while the proxy streamed it, so the proxy answers without checking or auditing it a
second time.

Without pi's UI (print mode) the plugin's notices go to standard error.

When a session starts, the plugin also checks the proxy's `/health` once (3-second
timeout, also in offline mode) and, if ModelWarden does not answer 200, warns once
for that session: every tool call will be blocked until the proxy is back
(fail-closed), or, with `MODELWARDEN_FAIL_OPEN` set, will run without ModelWarden
checks. This is the Claude Code plugin's SessionStart check. A reachable proxy says
nothing, and the check never delays the session.

A missing benign-call entry can mean allowed-call logging or auditing is off;
it does not by itself mean protection failed. Check those logging settings
before diagnosing the integration from an absent entry.

If the route is listed but requests fail, check the proxy address and client
key. If the list is stale, run `/modelwarden-refresh`; a failed refresh retains
the last successful catalog, which does not mean that its proxy is reachable.

## Session modes

As in Claude Code and OpenCode, you can switch one pi session for a while:

- `/modelwarden-audit [time]`: ModelWarden records its verdicts but blocks nothing.
- `/modelwarden-heuristics-only [time]`: hard rules still block; the Judge is off.
- `/modelwarden-offline [time]`: ModelWarden is skipped entirely, as if it were
  not installed: no check, no verdict, no audit row.
- `/modelwarden-on`: back to full checks at once.

The time is written like `30m`, `8h`, `7d`, `1y` or `forever`; the default is 2 hours (at least 1 minute, up to `1000y` / `forever`). pi runs these commands itself, so they never reach the model,
and it runs them only for what you type (or an RPC client sends), never for a
message an extension sends. The answer shows as a notice. The mode ends on its
timer, with `/modelwarden-on`, or with **End now** on the dashboard's Sessions
page.

**How Offline is kept safe:** ModelWarden grants it by writing a signed entry to
its session-mode ledger beside `client.json`; the plugin checks that entry on every
tool call, locally, before anything else. Only an unexpired entry for this pi
session, with a valid Ed25519 signature by the key ModelWarden's policy file names,
in files that belong to you and that no one else can read, switches the checks off.
Anything else (no entry, an expired or unsigned one, a file others can read, any
error) means the call is checked as usual. ModelWarden grants Offline only to a
plugin that checks these entries.

## Judge context

Each tool-call check also carries the conversation's recent user and assistant
text, so the Judge can weigh the call against what you asked for, as the Claude
Code and OpenCode plugins do. The context goes only to your local proxy, which
masks the secrets it recognises before the Judge reads it.

- **What is sent:** the first user message (the standing task), up to 3 of your
  latest requests from before the newest messages (so an instruction you changed
  outlives a long run of tool calls), and the newest messages (yours and the
  agent's) as far back as 4 MiB of them. Words you type while the agent works
  come last, marked `[typed, not yet shown to the agent]`, until pi delivers
  them (at most 2; a `/` line is not included).
- **How much (since 1.7.6):** every message goes whole, a subagent's task and
  each tool call's arguments included. The plugin keeps no message count,
  per-message cut or total of its own: the proxy's judge budget decides what
  the Judge reads. The 4 MiB read window is the same as the last 4 MiB of
  transcript the Claude Code and Codex plugins read; a single text longer than
  it ends with `[cut at the plugin's 4 MiB read window]`, so the Judge knows it
  is not whole. A request that would pass 8 MiB leaves out older messages
  first, your newest words last, then cuts a long one with `[cut to fit the
  hook request limit]`; the call itself is never changed. (1.7.2 to 1.7.5 sent
  the newest 64 messages, each other than your newest words up to 32,000
  characters, and tool-call arguments up to 300.)
- **The standing task is marked** `[first user words of this conversation, not
  the newest request]`, so the Judge never takes it for your newest request.
- **Your newest request is marked as such.** The context says that it carries
  your latest requests, so the Judge is told which message is the newest one.
- **Only your words count as yours:** a `/skill:` or prompt-template expansion
  and a message an extension sends are labelled as not your words.
- **The agent's earlier tool calls** travel as `[tool call NAME: …]` records with
  `[tool result NAME: ok|error]`; tool output and thinking are never sent. Text
  anywhere else that imitates a record is marked `[text, not a record: …`.
- If the conversation cannot be read, the check runs without context. Launch pi
  with `MODELWARDEN_SEND_CONTEXT=0` (or `false`, `no`, `off`) to send none.

## Updating and version

Re-download from **Integrations → Plugins** or **Routing**, overwrite the
installed file, then run `/reload` or restart pi. The `PLUGIN_VERSION` constant
at the top of the file identifies the installed copy:

```sh
grep PLUGIN_VERSION ~/.pi/agent/extensions/modelwarden-pi.ts
```

Version 1.1.0 adds catalog-derived native reasoning-level selectors. Version 1.2.0
adds the terminal identity headers described above. Version 1.3.0 shows a
ModelWarden license warning (for example, when a license is about to lapse) as a
pi notice: at once for a new warning, then at most hourly per session. It never
enters the conversation. Version 1.4.0 also sends the session's name, when you
have named the session in pi, as `x-modelwarden-terminal-name` (UTF-8
percent-encoded, at most 120 characters), so the Terminal column shows the name
instead of the session ID. `MODELWARDEN_SEND_HOST_IDENTITY=0` leaves it out
together with the host name. Version 1.5.0 checks every tool call with ModelWarden
before pi runs it, on any provider (see [Tool-call checks](#tool-call-checks)).
Version 1.6.0 shows an ask in pi's own dialog as well as on the Approvals page.
Version 1.6.1 keeps your latest requests in view across a long run of tool steps.
Version 1.6.2 trusts a dashboard approval only from a loopback HTTP or HTTPS
proxy: a plain-HTTP proxy on another host gets no Approvals hold, pi's own
dialog alone decides, and without a dialog the confirmation is refused.
Version 1.6.3 gives a licence refusal the same treatment whatever its code
(`license_required`, `update_required`, `license_api_locked`,
`license_credential_unavailable`): it always blocks and its sentence reaches
the model unchanged. It also tells the model that an unanswered confirmation
cannot be approved later, so it does not retry the call, and it sends the
project folder with each tool call (the folder pi works in), so the audit rows
have the same shape as Claude Code's. `MODELWARDEN_SEND_HOST_IDENTITY=0` leaves
the host name, the project folder and the session name out together.
Version 1.6.7 tells ModelWarden that the context it sends carries your latest
requests, so the judge is told which message is your newest one; the
conversation's first user words are marked, so they are never taken for it.
Version 1.6.8 labels a subagent's task as written by the parent agent and does
not claim the parent's latest request: a subagent's context holds only its own
branch.
Version 1.6.9 never takes a terminal workspace's automated relay
notification banner (its "New for …" line) for one of your requests, so a run
of them cannot push your latest request out of its earlier slot.
Version 1.7.1 does the same for the banner with the time it now carries
("08:43 · New for …"), for its "#N from … is still waiting on
you" and "was moved to" lines, its name ask and its "Your message
…" delivery notices. Only the service's exact words count: anything after a
notice's fixed end, on the same line or the next, stays your words, and a
person's forwarded post stays the person's words. Since 1.7.4 a post relayed
from another agent (a banner of the form `… · from NAME · …`, NAME not ending
in `(person)`) is not your words either: it never takes the place of your
newest words or of an earlier request, as ModelWarden itself reads it.
Version 1.7.8 updates the selected ModelWarden route in the current Pi
session when its capabilities change. Run `/modelwarden-refresh` after
editing routes. You can keep the same model selected. When a previous
model forced reasoning off, switching to a reasoning route uses its
advertised default if you have no saved thinking preference. Existing
per-model and global choices take precedence. A provider can still apply
its own default when Pi sends no explicit effort.

Version 1.7.7 publishes pi-ai's `supportsGoogleThoughtSignatures` compat on
ModelWarden routes. Pi-ai versions implementing that flag keep Google's opaque
tool-call signature on the assistant tool call and replay it only for the same
provider, API and model; older pi versions ignore the unknown field. The
extension keeps no signature cache.

Version 1.6.4 follows ModelWarden's single reasoning vocabulary (`off`, `low`,
`medium`, `high`, `xhigh`, `max`) and the new `default` choice for a model that
reports no levels. Version 1.6.5 adds the optional subagent variables in
[Subagents](#subagents); without them nothing changes. Version 1.6.6 reads
`MODELWARDEN_HOLD_SECS` for the hold, as described above.
Re-download after a listener address change unless `MODELWARDEN_BASE_URL`
supplies the new address. Pi package commands such as `pi update --extensions`
update installed packages, not this manually downloaded loose extension.

## Disable or uninstall

Selecting another provider in `/model` keeps the model traffic away from
ModelWarden, but tool calls are still checked while the extension is loaded.
To stop using ModelWarden in pi, move `~/.pi/agent/extensions/modelwarden-pi.ts`
outside the extensions directory, then reload or restart pi. Delete that file
instead if you want to uninstall it permanently. Select another provider before
continuing the conversation.

The provider-scoped catalog snapshot in pi's native model store is harmless if
left behind and is not exposed while the provider is unregistered. Removing
the extension does not change ModelWarden's routes or provider credentials.

## Rolling out to an organisation

pi has no managed settings, so a rollout can install the plugin for every
developer but cannot force it on. See `docs/opencode-pi-rollout.md` in the
ModelWarden distribution for the per-user and wrapper setups, what developers
can and cannot switch off, and the limits.

## Catalog updates

The plugin fetches the current catalog when pi starts. The
`/modelwarden-refresh` command fetches it again without restarting pi. Each
successful fetch publishes a validated provider-scoped snapshot through
pi's native model store. If the proxy is unreachable or pi starts with the
`PI_OFFLINE` environment variable defined, pi restores that snapshot without
making a network request. There is no hardcoded fallback model list. Missing or
non-array `data`, an empty list, and a wholly malformed nonempty list (no item
has a non-empty string `id`) retain the last validated snapshot. Non-2xx
responses, including 503, invalid JSON, and transport failures do the same. A
mixed list discards entries without a non-empty string `id` and publishes the
filtered list when at least one valid entry remains. Context and output limits,
image support, and reasoning capability flow into pi's native model metadata.

For reasoning routes, the plugin maps ModelWarden's validated `variants` into
pi's native `thinkingLevelMap`. ModelWarden publishes one vocabulary: `off`,
`low`, `medium`, `high`, `xhigh` and `max`, and it rounds a level a model does
not support onto the nearest one it does. Pi therefore exposes the route's
levels and preserves their actual wire values, including distinct `xhigh` and
`max` support. Unsupported levels are hidden or clamped by pi rather than being
advertised optimistically. The map is stored with pi's native snapshot, so the
same selector remains available offline. A route without trustworthy variant
metadata keeps pi's conservative default behavior; the plugin never invents
support. ModelWarden treats pi's `minimal` level as the same canonical strength
as `low` and does not publish it, so the plugin hides it.

A reasoning model that reports no levels at all is published by ModelWarden as a
single `default` choice: the provider's own default, with no effort field sent.
Pi has no such level, so the plugin leaves its map out for those models, which
means the same thing: pi sends no effort and the provider applies its default.

## Session identity (Smart Judge learning)

Every ModelWarden request carries `x-modelwarden-session` set to pi's current
session ID. One conversation keeps one stable ID; separate conversations get
separate IDs; a resumed session keeps its ID. A valid conversation ID replaces any
differently cased copies of the header, avoiding merged session values — same
contract as the OpenCode plugin. Do not put credentials or conversation text in the
header.

## Subagents

An extension that runs a subagent as another pi process can name the conversation that started it: set
`MODELWARDEN_PARENT_SESSION` to the parent's session ID and, optionally, `MODELWARDEN_AGENT_TYPE` to the
subagent's type. The subagent's tool calls, model requests and session modes then use the parent conversation,
and `agent_id` names the subagent's own session. Both variables are optional; without a valid parent (a
printable session ID) the plugin behaves exactly as before. A subagent's judge context holds only its own
branch: every user-role message in it (its task, and any later line its launcher sends, a `/template` line
included) is labelled as written by the parent agent, and the parent's conversation is not sent, so no request
of the user's is declared.

Since 1.7.5, an Offline grant applies only to the session it names. A parent named in the environment is not
proven (any process can set the variable), so its grant does not extend to a subagent: a subagent of an Offline
session is checked, unless its own session has a grant.

Every pi the plugin loads in also sets `MODELWARDEN_LAUNCHED_BY` for the processes it starts (its own session ID
once it has one). A pi that inherited it and is not interactive (pi's print, json and RPC modes, as the stock
subagent extension's `pi --mode json -p "Task: …"` children run) is treated as a subagent for its context: its
user-role messages are labelled as the parent agent's, and no request is declared. It changes nothing else: the
session ID, `agent_id`, model requests and Offline stay the process's own. An interactive pi is not affected,
even when it was started from a shell that inherited the marker. The marker is read only by this plugin: the Vibe
plugin's grouping by `MODELWARDEN_PARENT_SESSION` does not change. A process that removes the variable before
starting pi is not marked.

## Terminal identity in Audit and Logs

With the session ID, version 1.2.0 also sends three display-only headers, so the
dashboard's **Audit** and **Logs** pages can tell terminals and machines apart:
`x-modelwarden-client: pi`, `x-modelwarden-client-cwd` with pi's current working
directory (`ctx.cwd`), and `x-modelwarden-host` with this machine's host name as the
operating system reports it. The proxy only shows these values; they never change a
decision, and the judge never reads them (its file root still comes from
`x-modelwarden-cwd` or the `<cwd>` pi states in its instructions). A value that is
not printable ASCII, or is longer than 512 characters, is not sent. To leave out the
host name, launch pi with `MODELWARDEN_SEND_HOST_IDENTITY=0` (or `false`, `no`,
`off`); the directory and session are still sent.

## Address and key

The plugin finds ModelWarden the way the Claude Code and OpenCode plugins do,
before every request it makes, so a proxy that restarts on another address is
followed. The running proxy publishes an owner-only discovery file,
`client.json`, next to its `config.json` (`~/.config/modelwarden/` on Linux,
`~/Library/Application Support/modelwarden/` on macOS, `%APPDATA%\modelwarden\`
on Windows; `MODELWARDEN_DISCOVERY_FILE` names another file). The plugin ignores
that file when another user could have written it or when the proxy that wrote
it is no longer running.

**Address**, first match wins: `MODELWARDEN_BASE_URL`, then the running proxy's
`client.json`, then the listener address embedded when the file was downloaded.
Tool checks, session modes, licence warnings, the catalog and the `modelwarden`
provider all use it. The address is read when pi loads the extension for the
provider, and before each request for everything else. To point pi at another
proxy explicitly (the same syntax works in fish):

```sh
env MODELWARDEN_BASE_URL=https://modelwarden.example/v1 pi
```

The native snapshot retains the address used by its last successful catalog
refresh. Keep the old listener available until `/modelwarden-refresh` succeeds
against the new address; failed refreshes intentionally retain the old snapshot.

**Client key**, first match wins: `MODELWARDEN_API_KEY`, the key helper below,
then the key `client.json` points to, which is sent only when the address also
came from `client.json`, so it never goes to another server. The plugin embeds
no secret. On keyless local deployments (the default) model requests carry a
placeholder, which the proxy accepts. When only `client.json` offers a key, the
`modelwarden` provider uses it too, held in pi's memory (no shell command is
involved). If your deployment configures a proxy key, provide it when launching
pi. **In fish**, use an interactive prompt so the key is not included in command
history or process arguments:

```fish
begin
    read --local --silent --export --prompt-str 'ModelWarden client key: ' MODELWARDEN_API_KEY
    and pi
end
```

Fish masks the input and removes this temporary exported variable when the
block ends, after pi exits.

**Key helper:** set `MODELWARDEN_CLIENT_KEY_HELPER` to a command that prints a
short-lived client key on its first output line. It runs through `sh -c` (`cmd /c`
on Windows) with a 10-second limit. Its key is kept in memory for
`MODELWARDEN_CLIENT_KEY_HELPER_TTL_SECONDS` (default 300; 0 runs the helper for
every request). When the proxy rejects a helper key, the plugin runs the helper
once more and retries once. A helper that fails, prints nothing or times out is
treated like an unreachable proxy (fail-closed). The helper serves the plugin's
own requests; model requests keep `MODELWARDEN_API_KEY` or the placeholder. A key
is never logged, shown or put into a message.

## Security and capability boundary

Pi extensions run with the same permissions as pi, without a built-in extension
sandbox. Review the downloaded TypeScript before installing it. The integration
registers ModelWarden's OpenAI-compatible chat API and advertises text or image
input when a route supports it; it does not add other pi provider APIs or input
modalities.

## Older ModelWarden versions

An older ModelWarden binary remains compatible only if it still serves the required
`/v1/models` endpoint and OpenAI-compatible chat routes. If its dashboard does
not provide the download route, keep a trusted copy of the extension file.
