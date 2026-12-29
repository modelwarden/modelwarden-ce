# ModelWarden plugin for OpenCode

This plugin does two things:

- **It checks tool calls before OpenCode runs them, on every provider.** Your
  conversation can use any model, including OpenCode's own providers. Before each
  tool that acts outside OpenCode runs, the plugin asks your ModelWarden proxy, and
  a call ModelWarden refuses never runs. OpenCode's own to-do list and questions
  to you are not checked. Without a valid licence, every checked call is refused
  with ModelWarden's licence message, which says how to get a free licence at
  modelwarden.ai. See [Tool-call checks](#tool-call-checks).
- **It adds ModelWarden's routes to OpenCode's model picker** and identifies each
  conversation to the proxy. Choose a model under the `modelwarden` provider to
  send the model requests themselves through ModelWarden. Installing the plugin
  does not change the provider selected for your conversation.

Model requests to other providers keep their existing connections; only their
tool calls are checked.

**OpenCode 1 and OpenCode 2.** One file works in both. In OpenCode 2 it checks
tool calls (with the Judge context and held approvals), adds the ModelWarden
models to the model picker and sends the conversation identity, as in OpenCode 1.
OpenCode 2 does not show its notices (license warnings, and that a call may be
waiting for your approval): they are log lines there, visible only with
`opencode --print-logs`. Watch the dashboard's **License** page, and decide held
calls on its **Approvals** page; a held call shows as a running tool call until
then. **Earlier ModelWarden
downloads (`modelwarden-opencode.mjs`) do not load in OpenCode 2 at all, and
OpenCode 2 gives no warning: install this file as below before you upgrade.**

## Install and select a model

1. Start your ModelWarden proxy. In its dashboard, open **Integrations → Plugins**
   and download `modelwarden-opencode.js`.
2. Save it in OpenCode's global plugin folder, `~/.config/opencode/plugins/`
   (create the folder if it does not exist), as `modelwarden-opencode.js`.
   OpenCode 1 and 2 both load every `.js` file in that folder; no `opencode.json`
   entry is needed. OpenCode 2 ignores a `.mjs` file there, so keep the `.js`
   name.
3. On the computer that runs ModelWarden, the plugin usually needs no key: it
   reads the key the running proxy publishes (see [Address and key](#address-and-key)).
   Otherwise, if your proxy requires a client API key, make `MODELWARDEN_API_KEY` available
   to the OpenCode process. The plugin declares that variable as its provider's
   credential source; it does not contain your key. (OpenCode 1: if your
   `opencode.json` already has a `modelwarden` provider entry with an `apiKey`,
   the plugin keeps that key and uses it for its own checks too.) **In fish**, enter the key
   at an interactive prompt so it is not included in command history or process
   arguments:

   ```fish
   begin
       read --local --silent --export --prompt-str 'ModelWarden client key: ' MODELWARDEN_API_KEY
       and opencode
   end
   ```

   Fish masks the input and removes this temporary exported variable when the
   block ends, after OpenCode exits. A GUI launch needs the variable in its own
   environment; it does not inherit an unrelated terminal's settings.
4. Restart OpenCode and open its model picker. Select a route under
   **ModelWarden** for the conversation you want to protect. Use that provider's
   route name rather than a similarly named model under another provider. In
   OpenCode 2 a route is `modelwarden/<route>`, and its reasoning levels are
   variants such as `modelwarden/<route>#high`. ModelWarden publishes the
   vocabulary `off`, `low`, `medium`, `high`, `xhigh`, `max` and rounds a level a
   model does not support onto the nearest one it does. A reasoning model that
   reports no levels at all offers the single variant `default`: the provider's
   own default, which sends no effort field. A new route appears after one
   or two OpenCode restarts: the plugin starts from the model list it saved
   before (kept up to an hour) and refreshes it in the background.

### Upgrading from the `.mjs` install

Earlier downloads were saved as `modelwarden-opencode.mjs` and listed in the
`plugin` array of `opencode.json`. Install the new file as above, then:

1. Remove only that entry from the `plugin` array; keep your other plugins and
   settings. If both stay, OpenCode 1 loads both and checks every call twice; the
   new plugin then shows a notice asking you to remove the old entry.
2. Delete the old `modelwarden-opencode.mjs` and restart OpenCode.

The plugin owns the generated `modelwarden` provider entry and model catalog;
configure routes and their capabilities in ModelWarden rather than adding static
copies to OpenCode.

## Address and key

The plugin finds ModelWarden the way the Claude Code plugin does, before every
request it makes, so a proxy that restarts on another address is followed. The
running proxy publishes an owner-only discovery file, `client.json`, next to its
`config.json` (`~/.config/modelwarden/` on Linux, `~/Library/Application Support/modelwarden/`
on macOS, `%APPDATA%\modelwarden\` on Windows; `MODELWARDEN_DISCOVERY_FILE` names
another file). The plugin ignores that file when another user could have written
it or when the proxy that wrote it is no longer running.

**Address**, first match wins: `MODELWARDEN_BASE_URL`, then the running proxy's
`client.json`, then the address of the dashboard you downloaded the plugin from
(this repository's standalone mirror: `http://127.0.0.1:3758/v1`). Tool checks,
session modes, licence warnings, the model list and the `modelwarden` provider's
model requests all use it.

**Client key**, first match wins: the `apiKey` of a `modelwarden` provider entry
in `opencode.json` (OpenCode 1), `MODELWARDEN_API_KEY`, the key helper below, then
the key `client.json` points to. That last key is sent only when the address also
came from `client.json`, so it never goes to another server. In OpenCode 1 it also
serves the `modelwarden` provider's model requests, in memory only (it is never
written to `opencode.json`); in OpenCode 2 the provider still takes its key from
`MODELWARDEN_API_KEY`.

**Key helper:** set `MODELWARDEN_CLIENT_KEY_HELPER` to a command that prints a
short-lived client key on its first output line. It runs through `sh -c` (`cmd /c`
on Windows) with a 10-second limit. Its key is kept in memory for
`MODELWARDEN_CLIENT_KEY_HELPER_TTL_SECONDS` (default 300; 0 runs the helper for
every request). When the proxy rejects a helper key, the plugin runs the helper
once more and retries once. A helper that fails, prints nothing or times out is
treated like an unreachable proxy (fail-closed). A key is never logged, shown or
put into a message.

## Tool-call checks

OpenCode calls the plugin before it runs any tool. The plugin sends the call
(tool, arguments, conversation and working directory) to the proxy's
`/v1/hooks/tool-call`, and ModelWarden's safety checks decide:

- **No objection:** the call runs, under OpenCode's own permission rules as before.
  A notice on the verdict (for example, that a held call was approved) is an
  OpenCode toast in OpenCode 1; OpenCode 2 logs it, visible with
  `opencode --print-logs`.
- **Refused:** the call does not run. The model receives
  `Blocked by ModelWarden: <reason>` as the tool's result, with a link to the
  call's audit event when there is one.
- **Confirmation needed:** with approvals enabled on an active license (Free,
  Community Edition, Professional, or Enterprise), ModelWarden holds the call on the
  dashboard's **Approvals** page (and via local CLI `mw-proxy approve <id>`),
  with its usual notifications, while OpenCode waits. Approve it and the call
  runs; deny it and the call is refused. If nobody decides in time, your expiry
  setting applies: refused by default, or the call runs when the expiry action is
  `allow`. After 15 seconds without a verdict the plugin shows a toast naming the
  page (in OpenCode 2, a log line seen only with `opencode --print-logs`). Without
  the approval flow, the call is
  refused.
- **No valid licence:** the call is refused with ModelWarden's licence message,
  which links to modelwarden.ai. This happens even when fail-open is set.

**Fail-closed by default.** If the proxy is unreachable, rejects the client key,
answers with an error or gives no verdict in time, the call is refused. That
covers the checks themselves and a held approval. The plugin waits up to 600
seconds when your Judge Timeout is 30: 240 for the checks, up to 300 for a held
approval (the proxy's hold for OpenCode), and 60 to spare. With a longer
Timeout the checks' part is ModelWarden's time for a call (twice the Timeout
plus 90 seconds, which the proxy reports with each verdict and on `/health`),
up to 3,590 seconds in all; each check tells the proxy that deadline. To make held approvals expire sooner, set
`MODELWARDEN_HOLD_SECS` (10–540 seconds; the same setting as the Claude Code
plugin). The plugin then sends it to the proxy, which holds the call no longer
than that, and waits 240 + that many + 60 seconds. Unset, the proxy's own hold
applies. To let calls run when ModelWarden cannot check them, set
`MODELWARDEN_FAIL_OPEN=1` (or `true`, `yes`, `on`) in OpenCode's environment.
Licence refusals still block.

A call on a ModelWarden route was already checked while the model's response
streamed through the proxy. The proxy recognises the same call when the plugin
reports it and does not check or audit it a second time. If another plugin
changed the call's arguments in between, the changed call is checked again.

OpenCode's own housekeeping tools (`todowrite`, `todoread`, `question`) are not
sent. OpenCode 2 names some tools differently (`shell` for `bash`, `subagent` for
`task`) and adds Code Mode: an `execute` call runs JavaScript that can call
other tools. The plugin sends each tool under OpenCode's own name, the `execute`
call with its code, and each tool that code calls as a call of its own.

If the plugin finds no tool hook in the OpenCode it is loaded into, it logs that
ModelWarden cannot check tool calls in that OpenCode version, rather than let
them run unchecked without a word. The client key, when there is one, goes only in the request's
`Authorization` header. It is never logged or shown to the model.

## Session modes

The plugin adds four commands to OpenCode's `/` list, in OpenCode 1 and 2, like Claude Code's
`/modelwarden-cc:audit`, `:heuristics-only`, `:offline` and `:on`:

- `/modelwarden-audit [30m|8h|7d|forever]`: Audit mode for this session. ModelWarden
  judges and records its tool calls but blocks none, like its global audit-only
  setting for this one session. Without a duration it lasts 2 hours; you can use
  arbitrary timetables (`m`, `h`, `d`, `w`, `y`, or `forever` / `indefinite` / `unlimited`, at least 1 minute).
- `/modelwarden-heuristics-only [30m|8h|7d|forever]`: Heuristics only for this
  session. ModelWarden's hard rules still block, but its judge is off, so there
  are no judge asks or judge blocks, like its global heuristics-only setting for
  this one session; calls the rules only flag follow the unjudged-flag setting.
  The same durations apply.
- `/modelwarden-offline [30m|8h|7d|forever]`: Offline for this session. The plugin
  skips ModelWarden entirely, as if it were not installed: no check, no verdict,
  no audit row. The same durations apply.
- `/modelwarden-on`: ends any of these modes at once.

Audit and Heuristics only cover the plugin's tool checks; a turn routed through a
ModelWarden route is still checked by the proxy, judge included.

**How Offline is kept safe:** ModelWarden grants it by writing a signed entry to
its session-mode ledger beside `client.json`; the plugin checks that entry on every
tool call, locally, before anything else. Only an unexpired entry for this
OpenCode session (or, for a subagent, its parent conversation), with a valid
Ed25519 signature by the key ModelWarden's policy file names, in files that belong
to you and that no one else can read, switches the checks off. Anything else (no
entry, an expired or unsigned one, a file others can read, any error) means the
call is checked as usual. ModelWarden grants Offline only to a plugin that checks
these entries, so an older plugin never shows Offline on the Sessions page.

The plugin sends the switch to ModelWarden and stops the command there, so it
never reaches the model: OpenCode then shows ModelWarden's answer as the
command's error. In OpenCode 1 a toast also says what ModelWarden did; OpenCode 2
has no plugin toasts, so there the answer is also a log line (`opencode
--print-logs`). The Sessions page shows the mode and can end it early. OpenCode
runs these commands for any caller of its command API, not only for what you
type, so ModelWarden blocks an agent's tool call that would run one. OpenCode's
own permissions still apply.

## Judge context

Each check also carries the conversation's recent text, so ModelWarden's Judge can
weigh a call against what you asked for. The context goes only to your local
proxy, which masks the secrets it recognises before the Judge reads it; a secret in
a format it does not know can still reach the Judge.

- **What is sent:** the conversation's first message (the standing task), up to 3
  of your requests from just before the newest messages (so an instruction you
  changed outlives a long run of tool calls, as in the Claude Code plugin), and the
  newest messages (yours and the agent's), up to 64.
  A message you type while the agent works is seen by the next check. An automated
  relay notification banner typed into the terminal (its "New for …" line)
  never takes one of the 3 request slots. Since 1.1.1 the same holds for the
  banner with the time it now carries ("08:43 · New for …"), for its "#N from …
  is still waiting on you" and "was moved to" lines, its name ask and its
  "Your message …" delivery notices. Only the service's exact words count:
  anything after a notice's fixed end, on the same line or the next, stays your
  words, and a person's forwarded post stays the person's words. Since 1.1.4 a
  post relayed from another agent (a banner of the form `… · from NAME · …`,
  NAME not ending in `(person)`) is not your words either: it never takes the
  place of your newest words or of an earlier request, as ModelWarden itself
  reads it.
- **How much (since 1.1.5):** every message goes whole, newest first, as far
  back as 4 MiB of them (the read window, as the Claude Code and Codex plugins
  read the last 4 MiB of their transcript); a subagent's task goes whole even
  after a long run has pushed it out of the newest messages. The plugin keeps no
  message count, per-message cut or total of its own: the proxy's judge budget
  decides what the Judge reads. A single text longer than the window ends with
  `[cut at the plugin's 4 MiB read window]`, so the Judge knows it is not whole.
  A request that would pass 8 MiB leaves out older messages first, your newest
  words last, then cuts a long one with `[cut to fit the hook request limit]`;
  the call itself is never changed. (1.1.2 to 1.1.4 sent the newest 64
  messages, each other than your newest words up to 32,000 characters, and
  tool-call arguments up to 300.)
- **The standing task is marked** `[first user words of this conversation, not
  the newest request]`, so the Judge never takes it for your newest request.
- **Your newest request is marked as such.** The context says that it carries
  your latest requests, so the Judge is told which message is the newest one.
- **The agent's earlier tool calls:** each goes as a record:
  - the tool's name and its whole arguments, short values first, so a file path stays visible even if the request limit cuts the message;
  - then `[tool result NAME: ok]` or `error` once OpenCode has run it.

  Tool output is never sent. A message with many steps keeps all of them. The call being checked has no record of its
  own, because the check itself carries it (the Claude Code plugin sends it, with
  no result; both are safe).
- **Records cannot be faked:** only the plugin writes them. Text anywhere else
  that imitates one (`[tool call …`, in any spelling) is marked
  `[text, not a record: …`.
- **Not your words:** text OpenCode or a plugin adds to a message (files, notes)
  is left out. A `/command` counts as the line you typed (`/name arguments`). Its
  template, which may come from the repository, is sent labelled
  `[command template, not the user's words]`. In a subagent conversation, your
  conversation comes first, and the subagent's task (written by the parent agent)
  and its work are sent labelled as agent-written.
- **Never a blocker:** if OpenCode cannot provide the conversation within 2
  seconds, the call is checked with the newest messages alone, or without context.
- **OpenCode 2 and /commands:** OpenCode 2 stores a command's expansion like
  typed text and tells plugins nothing, so the plugin reads the command files
  (`command/` and `commands/` in OpenCode's global folder and the project's
  `.opencode` folders) and the `command` entries of `opencode.json` itself. A
  message holding all of a template's fixed text, in order from its start, is sent
  labelled `[command template, not the user's words]`, with the arguments inside.
  A template with less than 24 fixed characters counts as typing, and a message
  with a stop or limit word (stop, wait, cancel, only, do not, …) always counts
  as your words, so a template can never demote a stop you typed. Commands from
  MCP prompts cannot be read, so their expansions still count as your words.
- **Known limits:** a command run before the plugin was loaded, for example in a
  conversation resumed after OpenCode restarted, cannot be told apart from typed
  text. Nor can a command whose text another plugin changes after this one has
  seen it.
- To send no context, set `MODELWARDEN_SEND_CONTEXT=0` (or `false`, `no`,
  `off`) in OpenCode's environment.

## Check that it is working

`/modelwarden-status` shows what the plugin is doing, one line each:

- `plugin:` the installed version;
- `proxy:` whether ModelWarden answers at the plugin's address;
- `client key:` where the key comes from (never the key), or `not needed`;
- `if unreachable:` `block`, or `allow` when `MODELWARDEN_FAIL_OPEN` is set;
- `routes:` how many routes the picker has, and when they were refreshed;
- `tool-call checks:` on, for every provider.

`/modelwarden-refresh` fetches the routes at once instead of waiting for the
hourly refresh; the model picker shows them after a restart. OpenCode answers
both commands itself, so neither reaches the model.

Ask OpenCode, with any provider, to perform one harmless tool call, such as
printing the working directory. For this check, ModelWarden must have safety
checking enabled and both `audit.enabled` and `audit.log_allowed` set to `true`
to record allowed calls. Find the matching call on the dashboard's **Audit**
page and compare its time, tool and session. A call checked by the plugin shows
the provider `hook:opencode`; a call on a ModelWarden route shows its route. The
model list confirms discovery; a corresponding audit event confirms that the call
reached the configured safety checks. A successful chat reply alone does not
prove that a tool call was evaluated.

A missing benign-call entry can mean allowed-call logging or auditing is off;
it does not by itself mean protection failed. Check those logging settings
before diagnosing the integration from an absent entry.

If models are missing, check that the proxy is running at the address embedded
in the downloaded file and restart OpenCode. If model requests fail with an
authentication error, check the client key supplied to the OpenCode process.

## Update, disable or remove

To update, download the new file from the dashboard, replace
`~/.config/opencode/plugins/modelwarden-opencode.js`, and restart OpenCode.
Re-download after changing the proxy's listening address as well. The
`PLUGIN_VERSION` constant at the top of the file identifies the installed copy,
and version 1.0.0 and later send it with the identity headers so Audit can name
the plugin build (the current 1.1.6 included):

```sh
grep PLUGIN_VERSION ~/.config/opencode/plugins/modelwarden-opencode.js
```

Keep exactly one copy of the plugin. OpenCode 1 runs every copy it finds, such
as one in a project's `.opencode/plugins/` folder and one in an `opencode.json`
entry, and each copy checks every tool call, so two copies check each call
twice. The plugin warns once when it detects a second copy; remove all copies
but one (normally the one in the global plugins folder).

Selecting a model from another provider stops sending that conversation's model
requests through ModelWarden; its tool calls are still checked. To remove the
integration, delete `modelwarden-opencode.js` from the plugin folder and restart
OpenCode. This does not change your ModelWarden routes or upstream provider
credentials.

## Rolling out to an organisation

To load the plugin for every developer, run one ModelWarden proxy per device and
deliver the plugin through OpenCode's managed settings. See
`docs/opencode-pi-rollout.md` in the ModelWarden distribution for the tested
setup, what developers can and cannot switch off, and the limits.

## Conversation identity and learning

The plugin discovers ModelWarden models and attaches the current OpenCode conversation ID as `x-modelwarden-session` to ModelWarden requests. The same conversation keeps the same ID; separate conversations have separate IDs. Other providers and unrelated request headers are preserved. A valid conversation ID replaces any differently cased copies of this header, avoiding merged session values.

Smart Judge learning requires this explicit conversation identity, its licensed settings, enabled allocation storage and the normal confidence/distinct-session rules. A static ID shared by every conversation, or a new ID for each request, does not represent distinct conversations correctly. If OpenCode provides no valid ID, the plugin does not invent one. Requests can still be judged, but headerless outcomes cannot create new learned decisions.

Clients without this plugin can supply `x-modelwarden-session` themselves, keeping one nonempty ID stable throughout each conversation and choosing a different ID for the next conversation. Do not put credentials or conversation text in the header.

## Terminal identity in Audit and Logs

With a valid conversation ID, the plugin also sends display-only headers, so the dashboard's **Audit** and **Logs** pages can tell terminals and machines apart:

- `x-modelwarden-client: opencode`;
- `x-modelwarden-client-version`: this plugin's `PLUGIN_VERSION` (`1.1.6`), so Audit can name the plugin build;
- `x-modelwarden-client-cwd`: the directory this OpenCode instance works in (OpenCode's plugin input `directory`);
- `x-modelwarden-host`: this machine's host name, as the operating system reports it;
- `x-modelwarden-terminal-name`: the conversation's title, UTF-8 percent-encoded and at most 120 characters, with `x-modelwarden-terminal-name-source: opencode_session_title`. The title comes from OpenCode's session events, or from one background lookup the first time a conversation has none yet, so the first request of a new conversation may go without it. It never delays a request; without a title the Terminal column shows the session ID.

The proxy only shows these values. They never change a decision, and the judge never reads them: its file root still comes from `x-modelwarden-cwd` or the working directory OpenCode states in its instructions. A directory or host value that is not printable ASCII, or is longer than 512 characters, is not sent. To leave out the host name and the title, set `MODELWARDEN_SEND_HOST_IDENTITY=0` (or `false`, `no`, `off`) in OpenCode's environment; the directory and conversation are still sent. Older copies of the plugin send only the conversation ID: their rows still name the conversation, with the client shown as unknown, the directory taken from OpenCode's instructions when stated, and no host.

Subagent conversations that OpenCode's task tool starts are reported under the conversation that started them: their tool calls and model requests carry the root conversation ID (the parent chain is followed up to 8 hops, and any lookup failure keeps the subagent's own ID), while `agent_id`/`agent_type` still name the subagent in Audit and Logs.

## License warnings

When ModelWarden's license needs attention (for example, it is about to lapse or has stopped), the plugin shows the warning as an OpenCode toast (in OpenCode 2, a log line seen only with `opencode --print-logs`; the dashboard's License page shows it too): at once for a new warning, then at most hourly per conversation. It checks the proxy's `/v1/license-warning` endpoint at most once a minute per conversation that uses the ModelWarden provider, in both OpenCode versions, with the client key described under [Address and key](#address-and-key), and never delays a request. A warning that comes with a tool-call verdict is shown the same way. The warning never enters the conversation.

## Session-start health check

When a new conversation starts, the plugin checks the proxy's `/health` once (with a 3-second timeout) and, if ModelWarden does not answer 200, warns once for that conversation (an OpenCode toast, or a log line in OpenCode 2): every tool call will be blocked until the proxy is back (fail-closed), or, with `MODELWARDEN_FAIL_OPEN` set, will run without ModelWarden checks. This is the Claude Code plugin's SessionStart check, and like it, it does not run for a subagent's conversation; with two copies of the plugin loaded, it still runs and warns once. A reachable proxy says nothing, and the check never delays the session.

## Programs OpenCode's shell starts (1.1.6)

Every command OpenCode's shell tool runs gets `MODELWARDEN_LAUNCHED_BY=opencode` in its own environment (OpenCode 2's shell `create.before` event; OpenCode 1's `shell.env` hook). So a program it starts inherits the variable, another agent included (`pi -p`, `claude -p`, `codex exec`). The ModelWarden pi plugin treats a pi that inherited it and is not interactive as a subagent: its user-role messages are labelled as the parent agent's. OpenCode's own environment is never changed, and this plugin never reads the variable, so the session, agent identity and Offline stay the conversation's own. A command the shell could not mark (an unwritable environment) simply runs unmarked.

## Maintainer reference

The canonical source is `crates/dashboard/assets/opencode-plugin.mjs.template`. Its rendered golden asset and this standalone file (`modelwarden-opencode.js`) must stay synchronized. `opencode_session_header_test` exercises the actual dashboard download in Node, including same/different conversations, provider isolation and invalid host input; `plugin_identity_header_test` covers the terminal identity headers and the host opt-out; `opencode_tool_hook_test` covers the tool-call checks against a fake proxy (each verdict, licence refusals, licence-warning toasts, the fail policy, the deadline and the key's privacy) and the judge context (`opencode_context_checks.mjs`: only typed words count as the user's, labelled templates and subagents, the first message kept, tool-call records and the escaping of every imitation, the 2 s cap and the opt-out) and OpenCode 2 (`opencode_v2_checks.mjs`: the default export's `setup` and `server()`, the v2 tool hook with each verdict and licence refusal, notices as log lines, the Judge context from v2's typed messages, subagents, the no-tool-hook warning and the old-install notice). The proxy side of the exactly-once check is in `crates/proxy/src/hook_gateway/dedupe.rs`. These inert fixtures are separate from a real OpenCode client smoke and browser acceptance.
