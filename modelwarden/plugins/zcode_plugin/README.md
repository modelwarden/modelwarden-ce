# modelwarden-zcode — ModelWarden checks in ZCode, and its models

A ZCode plugin with two jobs:

- **Hooks mode (since 0.2.0):** every tool call ZCode is about to run, on any
  provider (ZCode's own models included), is checked by your local ModelWarden
  proxy first, as with the Claude Code plugin. See [Hooks mode](#hooks-mode).
- **Model sync:** the SessionStart hook fetches ModelWarden's model catalog
  (`/v1/models`) and merges it into ZCode's provider store. Select a model
  under the `modelwarden` provider to send that conversation's model requests
  through ModelWarden as well. The sync makes routes available in the picker;
  it does not change your selected model or send requests from another
  provider through ModelWarden.

On current ZCode versions, the plugin looks for the personal provider
named `ModelWarden` in `provider_config.json`. It refreshes the available
models, input formats, tools, token limits and reasoning choices. It keeps
your order, manually configured entries and changes to individual fields.
The menu shows the route default last. The plugin backs up the previous
file to `provider_config.json.bak-modelwarden` before updating it.

Run `/modelwarden-zcode:sync-models` to refresh now. A sync never changes the
active model. Older desktop installations still use the legacy provider
store in `config.json`.

Each hook carries a `statusMessage`, so ZCode shows it by name
("ModelWarden: syncing your ModelWarden models", "ModelWarden: reading your
request for the safety check", "ModelWarden: checking this tool call"), except
the PermissionRequest hook, which stays unnamed so ZCode's own approval
question keeps its highlight.

**Safety model (the short version):** the sync never deletes a model entry it did not
create itself; values the proxy doesn't report (modalities, output limits) are
preserved, never overwritten with nothing; a dead or unparseable state never causes a
write. Your existing providers and hand-created model entries are preserved.

## Install and select a model

Use one marketplace installation for this plugin. Adding both the downloaded
folder and a repository or URL marketplace collides on the marketplace ID.
ZCode and Node.js must be installed, and the proxy must be running.

1. In the ModelWarden dashboard, open **Integrations → Plugins** (also available
   on **Routing**) and download `modelwarden-zcode.zip`.
2. Unzip it into a folder you will keep. The marketplace folder contains this
   README, `marketplace.json` and the `modelwarden-zcode` directory.
3. In ZCode, open **Settings → Plugin Management → Discover → + → local
   directory** and select that marketplace folder.
4. Install `modelwarden-zcode` from `modelwarden-zcode-local`.
5. Start a new ZCode session. SessionStart synchronizes the catalog, normally
   cached for one hour, and creates the `modelwarden` provider if it is missing.
   The session that first performs the sync may need one more restart before
   the picker shows the new entries.
6. If your ModelWarden proxy requires a client key, enter it in the ModelWarden
   provider's Settings. `MODELWARDEN_API_KEY` can supply it during a manual
   bootstrap, but a GUI session does not inherit an unrelated terminal's
   environment variables.
7. Open ZCode's model picker and **select a route from `modelwarden`** for your
   conversation. A similarly named model from another provider keeps using
   that provider's connection.

The local proxy also serves the archive at
`http://127.0.0.1:3758/routing/zcode-plugin.zip` when using its default address.
If you already have the ModelWarden source checkout, you may use
`modelwarden-binary/modelwarden/plugins/zcode_plugin` as the marketplace folder
instead of downloading a second copy.

The plugin's Codex compatibility manifest points to a separate empty hook file.
If the package is discovered by Codex, its ZCode hooks are not registered there.

## Hooks mode

Hooks mode is always on once the plugin is installed and enabled; there is no
switch. ZCode needs Node.js on its `PATH`, as for the model sync (see
[Limits](#limits)). Each hook is one command line that means the same in
ZCode's shell on every platform (`cmd.exe` on Windows, `sh` elsewhere).

**What happens to a tool call.** The PreToolUse hook sends each call (tool
name, input, ZCode session and call ids, working directory, project folder and
the plugin version) to `POST /v1/hooks/tool-call` as client `zcode`; Audit
shows it with provider `hook:zcode`.

- **Allowed:** the hook prints nothing, so ZCode's own permission rules and
  modes decide as before. The plugin never approves a call on your behalf.
- **Blocked:** ZCode refuses the call and shows ModelWarden's reason; a deny
  beats ZCode's own rules and yolo mode.
- **Needs confirmation:** with the approval flow active for your licence,
  ZCode shows its own approval card and the same call is listed on the
  ModelWarden **Approvals** page (dashboard login must be on); the first answer
  wins. An operator's approval there answers the card for that one call; a
  denial, or nobody answering in time, denies it. Without the approval flow the
  call is blocked. How ZCode's modes treat such a call is under
  [Limits](#limits).
- **ModelWarden unreachable:** ZCode itself lets a call run when a hook times
  out, crashes or cannot start, so the plugin blocks on its own: an
  unreachable proxy, an HTTP error or an unreadable answer is answered with an
  explicit deny (fail-closed). `MODELWARDEN_FAIL_OPEN=1` in ZCode's environment
  lets such calls run instead; a ZCode started from the desktop may not see
  variables set only in a shell. A missing Node.js, or a hook script that
  cannot load or crashes, is always refused (the hook exits with ZCode's deny
  code 2); `MODELWARDEN_FAIL_OPEN` does not change that.

A Bash call that a ModelWarden route already blocked (disarmed) is denied at
once with the route's reason, without a second check. A call the route already
checked is answered at once by the proxy, so it is checked only once. ZCode's
own to-do list, its questions to you and its session and goal notes
(`AskUserQuestion`, `TodoRead`, `TodoWrite`, `GoalRead`, `ReadSessionContext`)
are not checked; everything else is, including subagents (`Agent`/`Task`),
skills and the node REPL (`js`).

**Judge context.** ZCode gives a PreToolUse hook no conversation. The
UserPromptSubmit hook therefore keeps your prompts of each session in a private
file under ZCode's plugin data folder (`ZCODE_PLUGIN_DATA`), and each check
sends them along as the judge's context. Since 0.2.4 every prompt goes whole:
the plugin keeps no prompt count, per-prompt cut or total of its own, and the
proxy's judge budget decides what the Judge reads of it (before 0.2.4 it kept
8 prompts, the newest up to 1,280,000 characters and the others up to 32,000).
Your newest words are the last to go (since 0.2.3 a post relayed from another
agent as a multi-agent orchestrator notification banner — `… · from NAME · …`
with NAME not ending in `(person)` — never takes their place). The file stays
under 8 MiB by leaving out the oldest
other prompts first; a single prompt larger than that is cut with
`[cut to fit the hook request limit]`. A request that would pass 8 MiB leaves
out older prompts first, then cuts the newest with the same note; the call
itself is never changed.
Files of idle sessions are removed after 7 days. `MODELWARDEN_SEND_CONTEXT=0`
keeps and sends none. Tool results and model output are never sent.

**Proxy address and client key.** The hooks use, in order:
`MODELWARDEN_BASE_URL`; the `modelwarden` provider's address in ZCode
Settings (the provider the model sync creates); `MODELWARDEN_API_BASE`; the
running proxy's discovery file (`client.json` in ModelWarden's config folder,
or `MODELWARDEN_DISCOVERY_FILE`); then `http://127.0.0.1:3758`. The client key
is `MODELWARDEN_CLIENT_API_KEY` or `MODELWARDEN_API_KEY`, else the
`modelwarden` provider's API key in ZCode Settings, else the discovery file's
key; a key is only ever sent to the address it belongs to. If your proxy
requires a client key, paste it into the `modelwarden` provider's API key even
when you only use ZCode's own models: without it every call is refused with
HTTP 401 and therefore blocked.

**Licence warnings.** When ModelWarden denies or asks about a call, a due
licence warning (for example a coming cutoff) is added to that reason. With a
call it allows, ZCode 3.14.3 can't show a hook message, so the agent is asked to
pass the warning on to you. Either way, at most once an hour per warning on this
machine, and the decision itself never changes. A licence or update refusal
(`license_required`, `update_required`) is a deny whose reason says what to do.

### Session modes

Switch one ZCode session by typing one of these lines as your whole message
(the same modes as the other ModelWarden plugins; `[time]` such as `30m`,
`8h`, `7d` or `forever`, default 2 hours, at least 1 minute):

- `modelwarden: audit [time]`: ModelWarden records its verdicts for this
  session but blocks nothing.
- `modelwarden: heuristics-only [time]`: hard rules still block; the judge is
  off for this session.
- `modelwarden: offline [time]`: the plugin skips ModelWarden for this session,
  as if it were not installed. It reads the proxy's signed grant beside
  `client.json`; nothing is sent to the proxy while it holds.
- `modelwarden: on`: end this session's mode.

The UserPromptSubmit hook sends the switch to the proxy
(`POST /v1/hooks/session-mode`) and stops the line reaching the model; ZCode
shows ModelWarden's answer (the mode and its end time, or why nothing changed)
in its place. The line is never kept as judge context. If the proxy cannot be
reached, nothing changes and the answer says so. The dashboard's Sessions page
shows the mode and can end it.

Only you can switch a session. ZCode 3.14.3 runs this hook also inside its
workflow and expert child sessions, whose prompt a model or a workflow script
wrote; a line there is refused (those sessions carry an agent name and a
`sess_workflow_…` id). Task/Agent subagents run no hooks. A scheduled
automation (`CronCreate`/`CronUpdate`) whose prompt carries a mode line is
blocked, because ZCode would run that prompt as if you had typed it. ZCode
runs a plugin's slash command as its expanded text, so the switch is a typed
line, not a `/modelwarden-zcode:…` command.

### Limits

- ZCode needs Node.js on its `PATH` (the Node.js installer adds it on Windows;
  on macOS a ZCode started from the Finder may not see a Homebrew `PATH`).
  Without it every tool call is refused, with the shell's "node not found"
  message as the reason, and the model sync does not run.
- ZCode runs no hooks inside its Task/Agent subagent sessions, so tool calls
  made by a ZCode subagent are not checked by hooks mode (a `modelwarden`
  route still checks them). The call that starts a subagent is checked.
- ZCode's background memory-consolidation agent runs no hooks either; it is
  limited to ZCode's memory notes and read-only commands.
- A call ModelWarden asks about, by ZCode mode (ZCode 3.14.3):
  - **build, edit and yolo (full access):** ZCode shows its approval card;
    yolo does not skip it for a ModelWarden ask.
  - **plan:** ZCode itself refuses tools that are not read-only; a read-only
    call gets the card.
  - **auto:** ZCode itself refuses the call.
  - **Two calls ZCode would run without its card are blocked instead of
    asked,** so no asked call runs unanswered: `EvalWorkflowSnippet` (ZCode
    runs its approval step without a card in every mode), and in build or plan
    mode a Markdown `Write`/`Edit` inside ZCode's own storage folder
    (`ZCODE_STORAGE_DIR`, else `~/.zcode`), where ZCode keeps its memory notes
    and lets such writes run without a card. For the second, ask again in edit
    or yolo mode to get the card.
- **How long a check may take.** ZCode runs a call whose hook times out, so
  the PreToolUse hook always answers first, with your fail policy. It waits
  280 s when your Judge Timeout is 30, plus however much ModelWarden's time
  for a call (twice the Timeout plus 90 s, sent with each verdict as
  `hook_budget_ms`) exceeds 240 s, at most 3,590 s, inside the hook's
  `timeoutMs` of 3,600,000 (300,000 before 0.2.4; ZCode 3.14.3 honours it,
  measured). The plugin keeps that value per session in its data folder
  (`hook-budget/`, one small 0600 file per session, removed after 7 idle
  days), and each request tells the proxy what is left of the wait
  (`client_deadline_ms`), so the check ends before it.
- ZCode's card puts the focus on **Allow once**, so pressing Enter approves.
- ZCode's card shows the model's own `description` of the call first, and in
  build mode a Bash call's card may drop ModelWarden's reason; the agent is
  still told why ModelWarden asked.
- This is a check inside ZCode, not a sandbox. On ZCode's own models, prompts
  and model output do not pass through ModelWarden, and routing, failover and
  rate limits do not apply.

## Check that it is working

For hooks mode, ask ZCode (any model) to perform one harmless tool call, such
as printing the working directory, and find it on the dashboard's **Audit**
page under provider `hook:zcode`. For a route, check that the selected model
belongs to **ModelWarden** and compare the call's time, route and tool. For
either check, ModelWarden must have safety checking enabled and both
`audit.enabled` and `audit.log_allowed` set to `true` to record allowed calls.
A populated picker confirms catalog sync; it does not prove that your
conversation uses ModelWarden or that a tool call was evaluated.

A missing benign-call entry can mean allowed-call logging or auditing is off;
it does not by itself mean protection failed. Check those logging settings
before diagnosing the integration from an absent entry.

If the picker is stale, run `/modelwarden-zcode:sync-models`, review its health
result, then start a new session. If model requests fail, check the provider's
proxy address and client key.

## Update

Keep the same marketplace folder. Download the newer archive, extract it over
that folder, then refresh the marketplace and re-install/update the plugin in
ZCode. Start a new session and repeat the success check above. Synced models
update in place and hand-created entries remain. Do not uninstall just to
upgrade.

If your marketplace points to a source checkout, update that checkout and
refresh the marketplace instead. Rebuilding ModelWarden's embedded download
is a maintainer task, not an installation step for users.

## Disable

To use another provider for a conversation, select its model in ZCode. To stop
hooks mode and automatic catalog sync, disable `modelwarden-zcode` in
**Settings → Plugin Management**, then start a new session. Disabling the
plugin leaves its stored provider and models in place: selecting those routes
still sends requests through ModelWarden. For full removal, follow
[Uninstall](#uninstall).

## Automatic allocation learning

ModelWarden's automatic allocation learning needs a genuine conversation identifier
on each model request (`x-modelwarden-session`, or `x-session-id`). The identifier
must remain the same throughout one conversation and differ between conversations.

ZCode 3.14.3 sends each conversation's own ID as `x-session-id` on its model
requests (the bare ID, without ZCode's `sess_` prefix), and ModelWarden takes it as
that conversation's session, so the plugin does not need to set
`x-modelwarden-session`. The tool-call checks key their calls by the same ID, so a
conversation's route requests and hook checks share one session. Do not configure a
fixed or global session header on the provider as well: one value for every
conversation is not conversation identity.

Ordinary ModelWarden judging and manually saved allocation decisions work either way.
The finding is pinned to ZCode 3.14.3 (read from its bundle, not yet from a live
session) and must be re-checked after a ZCode update.

## Manual sync

`/modelwarden-zcode:sync-models` re-runs the sync with `--force` (bypasses the 1 h
cache) and reports hook health. Takes effect next session.

## Uninstall

1. Disable the plugin (Settings → Plugin Management).
2. Remove the models the plugin created: with ZCode **quit**, sanity-check the
   config with `node <script> --check` (read-only), then remove the synced model
   entries from the `modelwarden` provider in `~/.zcode/v2/config.json` by hand —
   `--check` never removes anything. Models that existed before the plugin's first
   write are spared by design while the plugin ran; after the plugin is gone nothing
   protects them, so remove by hand whatever you want gone. The plugin-created ids are
   `ownership − preexisting` in the cache record — list them with
   `jq -r '.ownership - (.preexisting // []) | .[]' ~/.cache/modelwarden-zcode/models.json`
   and remove those keys from the provider's `models` object. (Do this before
   deleting the cache — the ownership record lives in
   `~/.cache/modelwarden-zcode/models.json`.)
3. Uninstall the plugin in the ZCode UI. **Removing the marketplace is not enough** —
   it does not uninstall plugins or delete cache.
4. Remove the marketplace (the repo folder needs no cleanup; for a URL installation also re-check
   `~/.zcode/cli/plugins/known_marketplaces.json`).
5. Optionally delete the `modelwarden` provider entry itself from
   `~/.zcode/v2/config.json` (with ZCode **quit**) — only after step 2, and only
   if you don't want the entry re-bootstrapped by a future re-install.
6. Leftovers you may want to delete: versioned plugin copies
   `~/.zcode/cli/plugins/cache/<marketplace>/modelwarden-zcode/*/`, plugin data
   `~/.zcode/cli/plugins/data/modelwarden-zcode@<marketplace>/`, script cache
   `~/.cache/modelwarden-zcode/`, and the backup `~/.zcode/v2/config.json.bak-modelwarden`.

**Whole-file backup restore (last resort):** `config.json.bak-modelwarden` is the
state *before the most recent plugin write* — not a last-known-good snapshot. Quit
ZCode first, restore, restart. Prefer targeted removal (step 2).

## Things that are by design (not bugs)

- **Deleting the `modelwarden` provider in Settings does not stick** while the plugin
  is enabled — the next session re-bootstraps it. Disable the plugin first.
- **Hand-set `limit.context` values are replaced when the proxy reports a context
  value** (silent proxy rows preserve your value). Fix wrong limits in the proxy
  catalog, not in ZCode.
- Model id renames appear as a remove + add (id is identity); any pinned model
  selection breaks app-side.

## When things move / break

- **Proxy address changed:** update the provider entry's `baseURL` in ZCode — the
  sync self-heals on the next session start (it matches by name or baseURL). If the
  zip/manifest URLs moved too, re-add the marketplace with the new URL. If
  `plugins:update` fails for a url-zip marketplace: uninstall the plugin, remove
  and re-add the marketplace (re-pin the URL), then install again — the next
  SessionStart re-syncs the models. If the model
  list silently freezes on a stale catalog, that's this: check `last-run.log` for the
  "is the proxy address still correct?" hint.
- **ZCode app updated:** disable the plugin (Settings → Plugin Management), update
  ZCode, re-run the smoke suite (`tests/zcode_plugin_smoke/run_smoke.sh`), then
  `node <script> --check`, and re-enable the plugin. If
  `last-run.log` shows `SCHEMA-DRIFT`, the app stopped preserving plugin-written
  entries — writes are latched off; re-verify the schema with the post-upgrade
  probes below, then run `--force` to clear.
  Post-upgrade schema probes (sandbox: set `HOME`/`XDG_CACHE_HOME` to a scratch dir
  with a `.zcode/v2/config.json` containing a `modelwarden` provider entry, quit
  ZCode first for anything touching the real config):
  1. run the script once in the sandbox — exit 0, zero stdout, config gains the
     proxy catalog's models with `zcode.modalitiesConfigured` set;
  2. run it again — config byte-identical (freshness cache-hit);
  3. restart ZCode with the real config and confirm the provider entry still shows
     `limit`, `modalities` and `zcode.modalitiesConfigured` (the app's zod
     normalizer strips unknown sub-objects — that is what SCHEMA-DRIFT guards).
  4. with ZCode running, live-check the synced state:
     `jq '.provider | to_entries | map(select(.value.name == "modelwarden")) | .[0].value.models | keys | length' ~/.zcode/v2/config.json`
     should equal the proxy's catalog count, and the cache ownership record
     should be sane:
     `jq -c '{own: (.ownership|length), pre: (.preexisting|length)}' ~/.cache/modelwarden-zcode/models.json`
     (own ≥ pre always — plugin-created ids are own − pre).
  If the picker doesn't reflect new models after a restart, inspect
  `~/.zcode/v2/bots-model-cache.v2.json`.
- **Hook not firing:** `last-run.log` mtime older than ~7 days ⇒ disabled plugin,
  hook-schema breakage, or dead install. `/modelwarden-zcode:sync-models` reports it.
- **Caveats:** ZCode beta channels may resolve a different config store (the plugin
  syncs the stable path only). Dotfiles-synced `~/.zcode` across machines and
  NFS/network mounts are unsupported.

## End of life

When ZCode ships native model discovery for custom providers, this plugin's job is
done — uninstall it; your hand-created entries survive by design.

## Maintainer reference and experimental installation

When shipping source
changes, regenerate `crates/dashboard/assets/zcode-plugin.zip` so its README
and plugin members match the distributed tree. Customers do not need the
source checkout, smoke fixtures or a binary rebuild to install a downloaded
plugin.

The experimental URL marketplace is
`http://127.0.0.1:3758/routing/zcode-plugin-marketplace.json` on the default
listener. It relies on ZCode's loopback-HTTP archive-install support and must
not be the only installation path. Use it instead of a local marketplace,
never alongside one with the same ID. URL installations use the plugin
version as the update key. The downloaded-folder workflow above is the
ordinary customer path.
