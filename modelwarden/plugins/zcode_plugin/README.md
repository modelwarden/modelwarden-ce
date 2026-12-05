# modelwarden-zcode — ModelWarden Free checks in ZCode, and its models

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

The three hooks are named in ZCode: "ModelWarden: syncing your ModelWarden
models", "ModelWarden: reading your request for the safety check", and
"ModelWarden: checking this tool call".

**Safety model (the short version):** the sync never deletes a model entry it did not
create itself; values the proxy doesn't report (modalities, output limits) are
preserved, never overwritten with nothing; a dead or unparseable state never causes a
write. Your existing providers and hand-created model entries are preserved.

## Install and select a model

Use the local marketplace in this Linux source checkout. ZCode and
Node.js must be installed, and the proxy must be running.

1. Keep this checkout in a directory ZCode can read.
2. Find the marketplace folder at `plugins/zcode_plugin`, relative to the
   directory containing `Cargo.toml`. It contains `marketplace.json` and
   the `modelwarden-zcode` folder.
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
- **Confirmation verdict:** the Free hook blocks the call. It never turns a
  confirmation request into an allow, including when fail-open is enabled.
- **ModelWarden cannot check:** the hook emits an explicit deny by default.
  This includes a connection failure or HTTP timeout, an HTTP error (including
  a rejected client key), an unreadable verdict and an unknown decision. It
  also covers invalid JSON input, a missing tool name or session ID, and an
  unexpected error caught by the hook.

`MODELWARDEN_FAIL_OPEN=1` in ZCode's environment changes those handled
"cannot check" failures to no objection, so ZCode's own rules decide. This
includes unreadable verdicts and unknown decisions, not just connection
failures. It does not override a definite deny, a confirmation verdict, the
scheduled-mode-command guard or an already-disarmed command. If settings
cannot be resolved by the last-resort error handler, it has no fail-open
setting and denies. A ZCode started from the desktop may not see variables
set only in a shell.

The command wrapper uses `node ".../pre-tool-use.mjs" || exit 2`. A missing
Node.js or a script that fails to load or exits with an error therefore uses
ZCode's deny exit code; fail-open cannot change that shell-level guard. The
wait, counted from the start of the hook, is 280 s when Judge Timeout is 30,
plus however much ModelWarden's time for a call (twice the Timeout plus 90 s,
sent with each verdict as `hook_budget_ms`) exceeds 240 s, up to 3,590 s inside
the 3,600-second ZCode hook `timeoutMs` (300,000 before 0.2.4; ZCode 3.14.3
honours it). The plugin keeps that value per session in its data folder
(`hook-budget/`, one small 0600 file per session, removed after 7 idle days),
and each request tells the proxy what is left of the wait (`client_deadline_ms`),
so the handler reports a failure before ZCode's own timeout can fire. A host-side
timeout or output ZCode cannot read is a separate host limit: do not assume the
hook delivered its explicit deny in that case.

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
proxy's judge budget decides what the Judge reads of it. Your newest words are
the last to go. The file stays under 8 MiB by leaving out the oldest other
prompts first; a single prompt larger than that is cut with
`[cut to fit the hook request limit]`. A request that would pass 8 MiB leaves
out older prompts first, then cuts the newest with the same note; the call
itself is never changed. Files of idle sessions are removed after 7 days.
`MODELWARDEN_SEND_CONTEXT=0` keeps and sends none. Tool results and model output
are never sent.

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

**Keyless Community Edition.** ModelWarden Community Edition runs without licence
keys or licence expirations.

### Session modes

Switch one ZCode session by typing one of these lines as your whole message
(the same modes as the other ModelWarden plugins; `[time]` such as `30m`,
`2h` or `8h`, default 2 hours, at most 24 hours):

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
reached, nothing changes and the answer says so. Run `/modelwarden-zcode:status`
to inspect your session or `modelwarden: on` to end the mode early.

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
- The host behavior described here was recorded for ZCode 3.14.3. Re-check
  hook compatibility after updating ZCode; this README is not proof that a
  different host version honors the same callbacks, timeouts or exit codes.
- No objection from ModelWarden leaves ZCode's own permission prompts and
  modes in charge. The plugin never grants permission on your behalf.
- This is a check inside ZCode, not a sandbox. On ZCode's own models, prompts
  and model output do not pass through ModelWarden; request-side scanning and
  routed-request limits do not apply to that direct model connection.

## Check that it is working

For hooks mode, ask ZCode (any model) to perform one harmless tool call, such
as printing the working directory, and find it in your local ModelWarden audit
log under provider `hook:zcode`. For a route, check that the selected model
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

Keep the same marketplace folder path. Quit ZCode, back up the old folder
outside the installed marketplace, and replace its contents with the newer
archive's complete package. This avoids retaining files that the new package
no longer ships. Refresh the marketplace and re-install/update the plugin in
ZCode, start a new session and repeat the success check above. Synced models
update in place and hand-created entries remain. Do not uninstall just to
upgrade.

If your marketplace points to a source checkout, update that checkout and
refresh the marketplace instead.

## Disable

To use another provider for a conversation, select its model in ZCode. To stop
hooks mode and automatic catalog sync, disable `modelwarden-zcode` in
**Settings → Plugin Management**, then start a new session. Disabling the
plugin leaves its stored provider and models in place: selecting those routes
still sends requests through ModelWarden. For full removal, follow
[Uninstall](#uninstall).

## Session identity

A model request and its hook check need the same conversation identity to
appear under one session. ZCode 3.14.3 was recorded as sending each
conversation's own ID as `x-session-id` on model requests. The hook forwards
ZCode's hook session ID, and the proxy removes the ZCode prefix to match the
model-request ID. Re-check this after a ZCode update. Do not configure
a fixed or global session header for every conversation.

Ordinary ModelWarden judging and manually saved allocation decisions remain
available with your own judge configuration.

## Manual sync

`/modelwarden-zcode:sync-models` re-runs the sync with `--force` (bypasses the
1 h cache) and reports hook health. Changes take effect next session.

For a manual run, locate `modelwarden-zcode/hooks/sync-models.mjs` inside the
marketplace folder you installed. In a Free source checkout, use
`<source-root>/plugins/zcode_plugin/modelwarden-zcode/hooks/sync-models.mjs`.
Run `node "<script-path>" --check` first to check parsing and schema survival
without changing ZCode's configuration; it can fetch the catalog and write a
diagnostic log. Run `node "<script-path>" --force` only when you intend to
synchronize the model list. `--force` also clears the schema-drift guard, so
investigate any `SCHEMA-DRIFT` log entry and verify compatibility before using
it. You do not need a second repository or a machine-specific launcher.

## Uninstall

1. Disable the plugin (Settings → Plugin Management).
2. Remove the models the plugin created: with ZCode **quit**, back up
   `~/.zcode/v2/config.json`, check it with `node "<script-path>" --check`
   (does not change the ZCode config), then remove the synced model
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

- **Proxy address or client key changed:** update the `modelwarden` provider
  in ZCode. The hook address and key precedence is documented above; an
  explicit environment override can take priority over Settings. A rejected
  key appears as HTTP 401. Never include the key in a shared prompt or log.
- **Picker is stale:** run `/modelwarden-zcode:sync-models`, inspect
  `~/.cache/modelwarden-zcode/last-run.log`, then start a new session. A
  `STALE-FALLBACK` entry means sync is retaining a previous catalog because
  the proxy could not be fetched. Check the configured address and key.
  A populated picker alone does not prove that a conversation uses that
  provider or that hook checks are running.
- **Marketplace URL changed:** re-add it with the new URL. If ZCode cannot
  update a URL marketplace, uninstall that plugin, remove and re-add the
  marketplace, then install again. Keep only one marketplace with this ID.
- **ZCode app updated:** disable the plugin before updating, then check the
  new version's compatibility before re-enabling it. A `SCHEMA-DRIFT` entry
  means ZCode stopped preserving fields the plugin wrote; sync refuses to
  write. Keep the config and ownership-cache backups, use `--check`, and
  resolve the schema change before using `--force`. A forced refresh is not
  a substitute for verifying that ZCode retains the models and their limits
  after a restart.
- **Ambiguous provider:** an `AMBIGUOUS` log entry means more than one provider
  matches. The sync refuses to choose between them. Inspect the provider
  entries and back up the config before correcting the duplicate.
- **Hook not firing:** check that the plugin is enabled and Node.js is visible
  to the ZCode app, then start a new session. An old `last-run.log` timestamp
  can indicate disabled SessionStart sync or a broken installation; the
  harmless tool-call Audit check above separately verifies PreToolUse.
- **Unexpected blocks:** inspect the reason before changing settings. An
  unreachable proxy, an HTTP error, an unreadable answer and an unknown
  decision block by default. Fail-open changes those handled failures and
  allows unchecked calls; use it only if that is the behavior you intend.
- **Missing benign-call Audit entry:** check safety checking, `audit.enabled`
  and `audit.log_allowed` first. Allowed-call logging can be off. Repeat the
  check with a new harmless call and compare its time and session.
- **Config paths and platform limits:** the sync uses
  `~/.zcode/v2/config.json`. `~` means your home directory on that machine.
  Cache and log paths use `$XDG_CACHE_HOME/modelwarden-zcode` when set, or
  `~/.cache/modelwarden-zcode` otherwise. ZCode beta channels may use a
  different config store. Network-mounted or cross-machine synchronized
  ZCode config directories are unsupported by this sync.

## If ZCode adds native model discovery

Native discovery may replace the catalog-sync job, but this plugin also
provides tool-call checks. Disabling or uninstalling it stops those checks as
well. Review both jobs before removing it; hand-created provider entries are
preserved while the sync runs.

## Source package

The local marketplace uses the checked-in manifest and plugin members.
Keep those files together when moving the marketplace to another directory.
