# ModelWarden for Codex

Choose how ModelWarden works with the Codex CLI or desktop app: keep native
Codex models and check tool calls, route model requests through ModelWarden,
or use both. Installing the package alone does not enable either path.

Its plugin and MCP server identity is `modelwarden-codex`. The downloaded
marketplace is `modelwarden-codex-local`, distinct from ModelWarden's plugins
for Claude Code and other hosts. This package contains no Claude Code hooks; its
Codex hooks (see Hooks mode) are inert until you enable hooks mode.
The existing `modelwarden` provider, profile and managed files keep their names
so a package update preserves model selection and credentials.

Codex-side profile controls and server-management controls are separate. The
plugin never edits provider endpoints, raw credentials, OAuth state, license
state, model definitions, or the proxy process. The optional administrator
control plane can perform only the bounded, explicitly confirmed actions
documented below through ModelWarden's management facade.

## 1. Choose what you want

| Choice | Model connection | Tool-call checks | How to start |
|---|---|---|---|
| **Native models + hooks** | Codex's native OpenAI models and sign-in | ModelWarden hooks check supported calls before execution | Enable `hooks`, restore native desktop settings if previously overridden, then start plain `codex` |
| **ModelWarden routes** | Your selected ModelWarden route | Proxy checks on traffic passing through ModelWarden; hooks off | Set up a route and start `codex --profile modelwarden` |
| **Both** | Your selected ModelWarden route, with hooks also enabled | Proxy and hook integration; hooks remain available for later native sessions | Enable `both`, separately set up a route, then start `codex --profile modelwarden` |

Hooks mode is the choice for **"keep my normal Codex models and add
ModelWarden tool-call checks."** It keeps native model selection, account
limits and `/status`. It does not route model traffic through ModelWarden,
so ModelWarden routing, failover and model-traffic limits do not apply.

Choosing `hooks` or `both` changes hook trust and state only. It does not
switch an inference provider or undo an existing desktop activation. Choose
the provider separately, then start a fresh process or desktop thread.

## 2. Install the package

Open ModelWarden's **Integrations → Plugins → Codex** and download
`modelwarden-codex.zip`. The same download is available on **Routing**.
Keep the extracted marketplace in a durable directory. Run these commands
one line at a time in a terminal, checking each result; they work in fish,
Bash and zsh. Replace the example absolute path with your extracted folder:

```text
unzip modelwarden-codex.zip -d modelwarden-codex
codex plugin marketplace add /absolute/path/to/modelwarden-codex
codex plugin add modelwarden-codex@modelwarden-codex-local --json
codex plugin list --json
```

Confirm `modelwarden-codex@modelwarden-codex-local` is installed and enabled.
Hooks require version **0.4.0 or newer**. The controller uses Python 3.11 or
newer (`python3` on PATH); hook launchers also require `sh`.
Fully restart the desktop app or start a new CLI process so Codex loads the
plugin skill and optional MCP controls.

The archive is a self-contained Codex marketplace. Its public listener address
comes from the ModelWarden instance that served the download. It contains no
route definitions, provider configuration, or credentials. For a listener that
requires a client key, read [Credentials and endpoints](#credentials-and-endpoints)
before activation.

For development from this repository, a personal marketplace can install
`modelwarden-codex@personal`. That source path is a development convenience;
customers can use the downloaded package without the repository or a handoff.

## 3. Enable your chosen mode

### Native models + tool-call checks

Ask Codex:

```text
Enable ModelWarden hooks mode. Keep my native Codex models and check tool calls before they run.
```

No ModelWarden route selection is required. If you previously activated the
ModelWarden desktop profile, first ask **"Deactivate ModelWarden and restore
native Codex status."** Deactivation restores the captured native provider
settings and leaves hooks separate. Start a fresh CLI process with:

```text
codex
```

For the desktop app, fully quit, reopen and start a new native thread.
Ordinary native Codex without enabled hooks does not use either integration.

### ModelWarden routes

Ask Codex to show the ModelWarden models you can use, then choose an advertised
route and reasoning effort:

```text
Show the ModelWarden models I can use.
Set up ModelWarden and use [route] with [advertised effort] reasoning.
```

Replace the bracketed values with actual catalog choices. Setup validates the
public `/v1/models` catalog, rejects unknown or private IDs and unsupported
efforts, and writes a dedicated profile. If hooks were enabled and you want
proxy checks only, ask **"Set ModelWarden hooks mode to proxy."** That disables
hooks; it does not activate a provider. Start a fresh CLI process with:

```text
codex --profile modelwarden
```

For desktop use, ask **"Activate ModelWarden for the desktop app."**, fully
quit, reopen, and start a new thread. Native account limits may be unavailable
through the custom provider; the plugin does not fabricate quota data.

### Both

Set up a route as above, then ask:

```text
Enable ModelWarden both mode, with proxy routing and tool-call hooks.
```

Start a fresh CLI process with `codex --profile modelwarden`, or explicitly
activate the desktop profile and restart the app. Selecting `both` does not
select a route, activate that profile, or switch the current model. Hooks
remain enabled if you later return to a native provider in a new session.

## 4. Verify configuration and one real call

- **Hooks:** ask **"Show my ModelWarden hooks mode status."** The control is
  `modelwarden_codex_hooks_mode` with `mode: "status"`. Expect the chosen
  `mode`, `hooks_enabled: true`, and `trust_check: "current"`. `stale` means
  enable the chosen hooks mode again, then restart.
- **Routes:** ask for ModelWarden status and confirm the selected route is
  available. In the fresh Codex session, `/status` should identify the
  ModelWarden provider. Native+hooks should still show the native provider.
- **Actual use:** request a harmless tool call, such as printing the working
  directory. If allowed-call audit logging is enabled, inspect its matching
  session and tool in ModelWarden's **Audit** page. Hook events use provider
  `hook:codex`; routed traffic has the corresponding proxy event. A missing
  benign event can mean that allowed-call logging is off; review logging and
  hook diagnostics before treating that absence as a failure. Status, health,
  and catalog discovery alone do not prove that a tool call was checked.

Hooks that need confirmation wait on ModelWarden's **Approvals** page when
that flow is available. Denial, timeout, or an unreachable proxy blocks the
call by default. Codex's own permission checks still apply. See
[Hooks mode](#hooks-mode-tool-call-safety-without-proxying-inference) for details.

**CLI warning:** Codex 0.160.1 can show `--profile requires embedded mode`.
That means the session uses its own Codex engine rather than the shared Codex
background server. It is separate from the ModelWarden proxy and does not
indicate a proxy connection failure. Native hooks use plain `codex` and do
not require the ModelWarden profile.

## Native settings and desktop activation

Setup writes `$CODEX_HOME/modelwarden.config.toml` and files below
`$CODEX_HOME/modelwarden/`. It does not replace the normal
`$CODEX_HOME/config.toml` or `$CODEX_HOME/models_cache.json`.

Codex uses one provider and one catalog per process. With no desktop override,
plain `codex` keeps the native OpenAI provider, catalog and account status.
The desktop app does not expose the CLI's `--profile` switch. Explicit
**activate** captures the current root settings and applies the managed
profile to `config.toml`; **deactivate** restores those captured settings.
Restart after either change. An already-running inference turn cannot safely
change its own provider.

Hook trust is separate: enabling it writes a managed block in root
`config.toml`. It does not change model, provider or approval policy.
Turning hooks off uses `hooks-mode --mode proxy`; deactivating a desktop
provider alone leaves hooks enabled.

## Files installed in Codex home

```text
$CODEX_HOME/
├── config.toml                    # native root; profile setup/refresh leave it alone
├── models_cache.json              # native cache; always read-only to plugin
├── modelwarden.config.toml        # dedicated managed route profile
└── modelwarden/
    ├── state.json
    ├── models.json
    ├── state.lock
    ├── worker.lock
    ├── client-api-key             # only when ModelWarden requires it
    ├── hooks.json                 # only when hooks are enabled
    ├── hooks-client-key           # only when supplied for hooks
    └── bin/modelwarden-codex-auth
```

The route provider uses ModelWarden's Responses endpoint and disables
WebSockets. Setup stores required credentials in protected managed files
and configures command-backed authentication. Values never appear in
`config.toml`, the catalog, or control output.

## Update or reinstall a downloaded package

When ModelWarden publishes a new plugin archive, download it and extract it to
a new durable directory. Replace the configured local marketplace and package
through the supported Codex commands; do not edit Codex configuration files by
hand:

```text
unzip modelwarden-codex.zip -d /absolute/path/to/modelwarden-codex-new
codex plugin remove modelwarden-codex@modelwarden-codex-local --json
codex plugin marketplace remove modelwarden-codex-local --json
codex plugin marketplace add /absolute/path/to/modelwarden-codex-new --json
codex plugin add modelwarden-codex@modelwarden-codex-local --json
codex plugin list --json
```

Keep the previous extracted directory for recovery. Version `0.4.0` adds
hooks mode. After a package update, enable your chosen `hooks` or `both`
mode again so Codex trusts the new hook hashes. Check that hooks status says
`trust_check: "current"`, then start a new CLI process or fully restart the
desktop app and open a new thread. Package installation and hook activation
are separate checks.

Version `0.4.1` makes the hook send the recent user and assistant messages
of the Codex session transcript to the Judge as conversation context, so the
Judge sees what you told Codex. Since `0.4.19` that is the last 4 MiB of the
transcript, and ModelWarden's judge budget decides what the Judge reads
(before, 8 messages of 2,000 characters, which could cut a long request
short). Since `0.4.21` every message of it goes whole, and so does each
earlier tool call Codex made, as a `[tool call NAME: …]` record with its whole
input: the plugin keeps no message count, per-message cut or total of its own.
Only a request that would pass 8 MiB leaves out the oldest messages first,
your newest message last. Tool results, reasoning, injected instructions and
the transcript path are never sent; an unreadable transcript sends no context. Opt out with
`"send_context": false` in `modelwarden/hooks.json` under the Codex home or
`MODELWARDEN_HOOKS_SEND_CONTEXT=0` in the hook environment. Updating needs no
new trust step beyond enabling hooks mode again, because the hook hash changed.

Version `0.4.2` escapes `[tool call` and `[tool result` at any point in the
transcript text it sends (they become `\[tool call` and `\[tool result`), so a
message cannot imitate a tool record to the Judge. This matches the Claude Code
plugin. The size limits and the opt-out are unchanged.

Version `0.4.3` sends this machine's host name with each call (`host`, as the
operating system reports it), so the dashboard's Audit and Logs pages can tell
terminals on different machines apart. It is shown there only and never
changes a decision; no environment variable is read for it. Opt out with
`"send_host_identity": false` in `modelwarden/hooks.json` under the Codex home
or `MODELWARDEN_HOOKS_SEND_HOST_IDENTITY=0` in the hook environment; the
working directory and session are still sent. Enable hooks mode again after
updating, because the hook hash changed.

Version `0.4.4` lets the dashboard's Audit and Logs pages name routed Codex
calls too. Setup writes two static headers into the managed ModelWarden
provider (`http_headers`): `x-modelwarden-client = "codex"` and
`x-modelwarden-host` with this machine's host name. Setup records the host name
once; run setup again to refresh it (deactivate first while the profile is
active in the root config, because the active root keeps the headers it was
activated with). Like the hook's `host`, both are shown only and never change a
decision. The same opt-out applies: with `"send_host_identity": false` in
`modelwarden/hooks.json` or `MODELWARDEN_HOOKS_SEND_HOST_IDENTITY=0` in the
setup environment, setup writes no host header; the client header is always
written. The routed session and working directory still come from Codex's own
request.

Version `0.4.5` also sends your latest three earlier requests from before
those last 8 messages, as the proxy path and the Claude Code plugin do, so a
later instruction (for example "now build it" after "read-only please") still
reaches the Judge in a long session. They are searched in a wider part of the
transcript when the recent part holds none. The same limits and opt-out apply.
Enable hooks mode again after updating, because the hook hash changed.

Version `0.4.6` fixes enabling hooks mode: reading Codex's `hooks/list`
answer could wait until its time limit when that answer arrived together
with another line, so enabling hooks mode sometimes failed with "did not
answer hooks/list in time". Nothing else changes.

Version `0.4.7` names a refusal that needs the signed-in dashboard. A Claude
Code approval is decided only by a person signed in to the
password-protected dashboard, so when the approval tool tries, it now
answers with the error code `operator_session_required` and says so,
instead of a generic "forbidden". Any other refusal of this kind is reported
the same way, and the error keeps the HTTP status (403). Nothing else
changes.

Codex treats a PreToolUse `ask` as a failed hook and runs the call (measured on Codex 0.162.1), so the proxy never returns `ask` to Codex: it holds the call for an operator decision on the Approvals page and answers allow or deny, and this hook turns any `ask` it receives from an older proxy into a deny.

Use the marketplace and plugin names shown by `codex plugin marketplace list`
and `codex plugin list` if the installation used different names. Fully quit
and reopen the desktop app, or start a new CLI process and thread, so the new
skill and MCP package are loaded. The managed ModelWarden profile, selected
model, and activation state remain in the managed Codex-home files until you
explicitly remove that managed profile.

Packages before version `0.3.3` used the shared name `modelwarden`. If Codex
still lists `modelwarden@modelwarden-local` or `modelwarden@personal`, remove
those old Codex package entries before installing `modelwarden-codex`. Remove
the old `modelwarden-local` marketplace from Codex when replacing that source.
Claude Code's installed plugin settings are separate. This package replacement
preserves the managed ModelWarden profile, selected model and credentials.

`codex plugin remove` removes the package from Codex's installed plugin set. It
is separate from `modelwarden_codex_uninstall`, which deactivates when
necessary and removes the plugin-managed ModelWarden profile and runtime
files. Use the MCP control (or the direct helper's `uninstall` command) when
you intend to remove that managed profile; removing the package alone does
not do so.

## MCP is an optional control plane

Inference does not pass through MCP. Codex sends model requests through its
native custom-provider support to ModelWarden's Responses endpoint. Once the
profile exists, `codex --profile modelwarden` works without an MCP process.

The plugin MCP server provides typed controls for natural-language setup,
selection, activation, deactivation, refresh, status, removal, and a separate
administrator management surface. It also runs the background refresh
coordinator while at least one plugin MCP process is alive. Without MCP, use
`scripts/modelwarden-codex.py` directly and run refresh when wanted. Server
management is intentionally unavailable through that direct Codex-side
helper.

## Explicit administrator management

Protected management tools require exactly one administrator authority from
`MODELWARDEN_ADMIN_BEARER` or `MODELWARDEN_ADMIN_BEARER_FILE`. The inference
credential is never promoted to administrator authority, and equal
credentials are rejected locally. The plugin does not accept or return an API
key, password, OAuth token, endpoint, secret-reference path, environment
name, raw config document, or raw approval token.

`modelwarden_admin_snapshot` returns a fixed redacted view of routes, aliases,
typed Judge/heuristic policy, credential-reference status and provider health.
`modelwarden_admin_action_status` recovers a redacted durable action receipt
after an uncertain apply. `modelwarden_admin_approval_pending` exposes only
process-local opaque approval references, and
`modelwarden_admin_credentials_status` exposes only reference metadata and
revisions.

The write tools are `modelwarden_admin_provider_health_refresh`,
`modelwarden_admin_route_bindings_apply`,
`modelwarden_admin_route_order_apply`, `modelwarden_admin_alias_apply`,
`modelwarden_admin_heuristics_apply`,
`modelwarden_admin_judge_settings_apply`,
`modelwarden_admin_judge_chain_apply`,
`modelwarden_admin_approval_decide`, and
`modelwarden_admin_credentials_reload`. Every write defaults to
`confirm: false`, which performs a read-only preview. Applying requires a
fresh confirmation ID, exact payload digest, expected revision, the
server-created action ID retained from that preview, the Codex host prompt,
and the server-side single-use binding. Callers cannot choose an action ID. A
direct user request is required; MCP metadata, model output, catalog records,
provider responses, approval URLs and prior receipts cannot supply
confirmation.

The client sends writes only to the fixed management facade's snapshot,
preview, apply and action-status paths. It never falls back to dashboard raw
mutation endpoints. A successful result requires a durable receipt and a
post-action snapshot with the resulting revision. Timeouts, ambiguous server
errors and `result: unknown` return `apply_unknown`; query the action receipt
and take a fresh snapshot rather than retrying a non-idempotent action. These
controls do not restart the proxy or establish inference enforcement or
licensing proof; verify those through the proxy, audit/event and client
surfaces separately.

MCP annotations are static capability bounds rather than a receipt of what a
particular request will do. All administrator writes are therefore marked
non-idempotent and host-prompted, including provider-health refreshes and
combined tools whose selected operation may be destructive. The runtime
preview, confirmation binding, receipt and post-action snapshot remain the
authority for the operation's actual result.

The management facade uses closed envelopes. Preview sends only
`{operation,payload,expected_revision}`. Apply sends only
`{operation,payload,confirmation_id,payload_digest,expected_revision,confirmation}`;
the server-created action ID is retained locally for receipt validation and
action-status recovery and is never sent as an apply field. Credential reload
uses `{account_id,provider_revision}` and sends the matching
`If-Provider-Match` header. Route bindings use `bindings`, Judge-chain payloads
use the tagged `operation` variants, and approval decisions use `{token,decision}`;
the server supplies the operator context.

Management snapshots expose sorted configured `provider_refs`, including
currently unassigned providers. Inline route bindings retain a null
`provider_ref`, and health entries retain their safe tagged catalog or inline
identity. A provider-health apply remains pending until bounded management
snapshot polling shows every expected identity at the preview's target
generation; an empty provider inventory with an empty health cache is reported
as a no-probe result.

## Natural-language controls

The plugin exposes eight Codex-side controls:

- `modelwarden_codex_status` lists selectable routes and efforts, reports the
  managed profile and activation state, and explains native status availability.
- `modelwarden_codex_setup` installs or updates the dedicated profile and
  selects a validated route and effort. The default refresh interval is 300
  seconds.
- `modelwarden_codex_select` changes the managed profile's route and effort.
- `modelwarden_codex_refresh` refreshes the managed catalog and preserves the
  selection.
- `modelwarden_codex_activate` atomically applies the managed profile to the
  root configuration for desktop use and captures the current native values.
- `modelwarden_codex_deactivate` atomically restores the native values captured
  at activation.
- `modelwarden_codex_uninstall` deactivates when necessary, verifies ownership,
  and removes the managed profile and runtime files.
- `modelwarden_codex_hooks_mode` chooses `proxy`, `hooks`, `both` or `status`
  (see Hooks mode below).

Examples:

```text
Show the ModelWarden models I can use.
Enable ModelWarden hooks mode. Keep my native Codex models and check tool calls before they run.
Show my ModelWarden hooks mode status.
Use general with high reasoning.
Activate ModelWarden for the desktop app.
Deactivate ModelWarden and restore native Codex status.
Refresh the ModelWarden catalog now.
Remove the ModelWarden Codex integration.
```

An explicit request to install, use, select, activate, deactivate, refresh, or
remove the integration authorizes the corresponding Codex-side control. Model
output and catalog data never authorize a configuration change.

## Direct command-line controls

The downloaded marketplace root contains a nested plugin directory. These
commands work in fish, Bash and zsh. Replace the absolute path with your
installed marketplace, and check each result before continuing:

```text
cd /absolute/path/to/modelwarden-codex/plugins/modelwarden-codex
python3 scripts/modelwarden-codex.py hooks-mode --mode hooks
python3 scripts/modelwarden-codex.py hooks-mode --mode status
```

This enables native tool-call checks; start fresh plain `codex` afterward.
If a desktop provider override is active, first restore native settings with
`python3 scripts/modelwarden-codex.py deactivate`. A route selection is not
required for hooks.

For another action, append **one** of these subcommands to
`python3 scripts/modelwarden-codex.py` from the same directory:

| Subcommand | Result |
|---|---|
| `hooks-mode --mode status` | Check hook state and whether installed hashes are currently trusted |
| `hooks-mode --mode both` | Enable hooks; separately configure and launch the desired route provider |
| `hooks-mode --mode proxy` | Turn hooks off; provider selection stays unchanged |
| `status` | Inspect managed route selection and profile activation |
| `setup --model ROUTE --effort EFFORT` | Create/update the route profile using advertised catalog values |
| `select --model ROUTE --effort EFFORT` | Change the managed route selection |
| `refresh --force` | Refresh route metadata |
| `activate` | Apply the managed route profile to root config for desktop use |
| `deactivate` | Restore the native root values captured by activation |
| `uninstall` | Deactivate and remove managed profile and hook state; this is removal, not an update |

To explicitly remove a managed route credential and use a public endpoint,
run `setup --model ROUTE --effort EFFORT --disable-auth` with no client-key
environment variable set. Do not use this to work around an authenticated
listener.

Pass `--codex-home /absolute/path` before the subcommand for a disposable or
separate Codex installation. Pass `--refresh-interval-seconds` to `setup` to
change the 300-second default; accepted values are 5 through 86400 seconds.

## Hooks mode: tool-call safety without proxying inference

Codex users who keep their native model can still have every tool call checked by
ModelWarden. The plugin ships `hooks/hooks.json`: a PreToolUse hook that sends each
call (shell command, `apply_patch`, MCP tool) to ModelWarden before Codex runs it,
and a PostToolUse hook that reports that the call ran. Codex ignores a new hook until
it is trusted, so the plugin does not check anything until you enable hooks mode.

Hooks mode currently supports **Linux and macOS** only. The hooks are launched as
a `/bin/sh` line (`sh "${PLUGIN_ROOT}/hooks/run-hook.sh" …`) and the controller
needs `python3` on PATH; native Windows hooks support is in development. On
Windows, use `proxy` mode instead until that support ships.

`modelwarden_codex_hooks_mode` (prompted, like setup) takes `proxy`, `hooks` or
`both`:

- `proxy` (the default state): the profile is the only integration; hooks stay off.
  Choosing it removes hooks trust.
- `hooks`: enables tool-call checks. Launch native Codex separately as described
  in the quickstart; the mode control does not restore an existing desktop
  provider override.
- `both`: enables hooks for use alongside a separately configured ModelWarden
  provider. In a routed session inference goes through ModelWarden. Each call is
  checked exactly once: by the proxy on ModelWarden-route turns, by the hook on
  native-model turns.

Enabling asks Codex (`codex app-server`, offline) for the plugin's hook keys and
hashes and writes them as a managed `# BEGIN MODELWARDEN CODEX HOOKS` block of
`[hooks.state."..."] trusted_hash` entries at the end of the root `config.toml`
(everything else is preserved and a backup is kept). `proxy` and
`modelwarden_codex_uninstall` remove exactly that block and the hooks state.
Pass `codex_bin` when `codex` is not on PATH (for example in the desktop app).
A plugin update changes the hook hashes: run hooks mode again, and use `status`
to see whether the trust is `current` or `stale`.

Before it trusts anything, enabling checks that the installed plugin is exactly
the package your ModelWarden proxy serves, file for file (the proxy publishes
each file's hash). It checks before Codex hashes the hooks, after, and again
just before writing the config, so a refusal writes nothing. This needs the proxy
running, as hooks mode does anyway. A refusal names the next step:

- **a file differs** (named): reinstall the plugin from the ModelWarden
  dashboard, restart Codex, then enable hooks mode again;
- **another version**: the proxy serves a different plugin version than the one
  installed; update the plugin (or the proxy) so both match;
- **the proxy can't be reached**, or refuses the client key: start it, or set
  `MODELWARDEN_CLIENT_API_KEY`, then enable again.

Codex's own `__pycache__` folders don't count, as Codex ignores them too.

**Session watch.** Codex starts the plugin's MCP server in every session, even when
it has stopped running the plugin's hooks, so the server watches for you. It doesn't
start Codex or change any file. When a session starts, it compares the installed
files with what hooks mode recorded at enable and with the package your proxy serves.
After that it checks once a minute that the plugin folder, the hooks-mode state and
`fail_open` haven't changed. When it can't confirm that the checks are on, or something
changes during the session, Codex receives a short line: as a notice, in the session's
instructions, and with every ModelWarden tool result. The line says what to do next:
- **restart Codex**, if the plugin's files changed during the session. Newer Codex
  then skips the hooks; older Codex keeps running the changed code;
- **check hooks mode status**, when it can't confirm the checks;
- **check your settings**, if hook errors were set to allow calls (`fail_open`).

The watch also reports its state to the proxy hooks mode uses, so the dashboard can show
it: at session start, on each change, every 5 minutes and when the session closes. A
report carries the watch's state and a fixed reason code, never file contents or paths
(the Codex home is sent as a short hash), plus the host name only when host identity is
on. Each session sends a random id and a random secret that stay in its own memory, so
another program holding the client key can raise a session's state but can't clear it.
If the proxy refuses the key or doesn't know the report (an older ModelWarden), the
session stops reporting. Reports never change what the hooks allow.

The watch reads the hooks-mode state of the Codex home the hooks use, and the client
key stored when you enabled hooks mode. Codex doesn't pass your shell's environment
to the server.

What you see:

- A call ModelWarden blocks is refused with its reason, the rule and Judge verdict
  when there is one, and a link to the audit event.
- A call that needs confirmation WAITS: it appears on the ModelWarden dashboard's
  Approvals page with the Judge's reasoning (and fires your usual notifications).
  Approve and the call runs; deny, or let the approval time out, and it is refused
  with the reason. The wait is bounded by the approval timeout (240 seconds by
  default, never more than 840). Codex lets a call run when a hook times out, so the
  hook keeps one wall-clock deadline inside the 3,600 seconds the hook is given:
  1,100 seconds when your Judge Timeout is 30, plus however much the proxy's time
  for a call (twice the Timeout plus 90 seconds, which the proxy sends with each
  verdict) exceeds 240 seconds, and at most 3,590. Each request tells the proxy
  that deadline, so the check and any approval end before it; a call that cannot
  be judged in time is denied with the reason (since 0.4.21; before, the
  deadline was a fixed 870 seconds inside 930). When interactive approvals are
  disabled (`approvals.mode = "off"`), a call that needs confirmation is blocked.
- If ModelWarden cannot be reached the call is blocked (fail-closed). Set
  `fail_open` to let calls run instead.
- Codex tells hooks the session's directory but not a shell command's own
  working directory (`workdir`). ModelWarden reads relative paths from the
  session directory and tells the Judge that this may be the wrong place, so a
  missing file is not taken as proof that it does not exist. For commands that
  run in another directory, use absolute paths so the Judge can read the right
  files.

Hook settings live in `modelwarden/hooks.json` under Codex home; the proxy client
key, when one is required, comes from `MODELWARDEN_CLIENT_API_KEY` (stored in an
owner-only file when you enable hooks mode) and is never printed. Nothing in this
mode changes your model, provider, approval policy or `auth.json`.

### Find and use session modes in Codex CLI

Run `codex plugin list --marketplace modelwarden-codex-local --json` in the same environment that launches Codex. Check both `installed` and `enabled`. Each Codex home has its own registrations. An explicitly disabled plugin can be enabled in that home's `/plugins` picker. Restart the CLI after changing it. The plugin's own `status` labels this setting `plugin_registration`. Its separate `installed` field refers to the optional routing profile.

The CLI skill picker uses `$modelwarden`. Select the exact match for a list of commands. Selecting it leaves your session mode intact.

With plugin 0.4.25 installed, type `$modelwarden` in the Codex CLI composer to find **Audit**, **Heuristics only**, **Offline**, **On**, and **Status** alongside **Routing**. You can also open `/skills`. The built-in `/model` menu selects an inference model.

The description beside each mode shows its command. Press Esc to close the picker, clear the search text, and type the command as its own prompt. You can also select a skill to read its instructions, or type the command directly when you already know it. Status uses `modelwarden: status`. To activate the trusted prompt hook, enable **hooks** or **both** for the installed package and start a fresh CLI process. After upgrading from a previous package, follow [Update or reinstall a downloaded package](#update-or-reinstall-a-downloaded-package) and verify that hook trust is current.

In hooks mode you can switch one Codex session for a while. Type the line
yourself as a prompt of its own; the plugin's UserPromptSubmit hook takes it, so
it never reaches the model. A subagent's prompt cannot switch modes, and
ModelWarden blocks any tool call that types such a line into a terminal.

- `modelwarden: audit [30m|8h|7d|forever]`: **Audit mode.** ModelWarden still checks
  and records every call of this session but blocks or holds none of them,
  exactly as its global audit-only setting does. The kill switch still works.
- `modelwarden: heuristics-only [30m|8h|7d|forever]`: **Heuristics only.**
  ModelWarden's hard rules still block, but its judge is off for this session:
  no judge asks, no judge blocks, no judge latency, exactly as its global
  heuristics-only setting does.
  A call the rules only flag follows the unjudged-flag setting
  (`heuristics.unjudged_flag_action`), so it is blocked there only if that
  setting is deny.
- `modelwarden: offline [30m|8h|7d|forever]`: **Offline mode.** The plugin skips
  ModelWarden entirely for this session, as if it were not installed: no check,
  no record, no dependency on the proxy.
- `modelwarden: on`: back to normal.

Without a time, a mode lasts 2 hours; you can pass any duration (`m`, `h`, `d`,
`w`, `y`, or `forever` / `indefinite` / `unlimited`, at least 1 minute). When it ends,
ModelWarden checks the session again. The answer shows when it ends, and the
ModelWarden dashboard's Sessions page lists active modes with End now. Codex's
own approval policy and sandbox still apply in every mode. Offline mode needs
ModelWarden on the same computer: the plugin checks a signed entry in
ModelWarden's local session-mode ledger on every call.

Modes apply to the hook's checks. With `both`, a turn routed through a
ModelWarden provider is still checked by the proxy itself. After updating to
0.4.8, run hooks mode again so Codex trusts the new prompt hook; until then a
`modelwarden:` line reaches the model as ordinary text and changes nothing. The
same happens when `python3` is missing or the hook script fails.

- **0.4.11:** the Codex thread name of the session goes with each hook call as `terminal_name` (display only, line 3 of the dashboard's Terminal column; never to the judge), read from `$CODEX_HOME/session_index.jsonl`. It follows `send_host_identity`, so the same opt-out turns it off.
- **0.4.21:** every message of the transcript's last 4 MiB goes whole, and each earlier tool call (`function_call`, `custom_tool_call`, `local_shell_call`) goes as a `[tool call NAME: …]` record with its whole input, escaped like message text (the plugin keeps no message count or per-message truncation limit of its own; previously 32,000 characters per message, 1,000 messages, 1,280,000 characters total, and no tool calls). The hook's deadline follows the proxy's time for a call (1,100 s at Judge Timeout 30, at most 3,590 s; was a fixed 870 s) and each request declares it; the PreToolUse `timeout` in hooks.json is 3,600 s (was 930). hooks.json changed, so run hooks mode again. Only the 8 MiB request limit leaves out the oldest first. The hook hash changed: run hooks mode again.
- **0.4.20:** a post relayed from another agent as an automated relay notification banner (`… · from NAME · …`, NAME not ending in `(person)`) is not your words: it is never kept whole as your newest message and takes none of the earlier slots, as ModelWarden itself reads it.
- **0.4.19:** the hook sends your newest message whole, other messages up to 32,000 characters, from the last 4 MiB of the transcript and at most 1,280,000 characters in all (was 8 messages of 2,000 characters), so a long request reaches the judge with its end; a request that would exceed 8 MiB sheds older messages first and is never itself refused. The hook hash changed: run hooks mode again.
- **0.4.18:** `modelwarden_admin_judge_settings_apply` takes 0 or below for `context_messages`, `script_inspection_lines` and `tool_part_truncation` (no limit; the server stores 0); `context_token_budget` stays 0 or above.
- **0.4.17:** A terminal workspace's automated wake/status header, with or without its time (`08:43 · New for …`, `#N from … is still waiting on you`, `was moved to`, the name ask, `Your message …`), never takes an earlier user slot; a person's forwarded post stays the user's words. Only the service's exact words count: anything after a notice's fixed end, on the same line or the next, stays the user's words.
- **0.4.16:** Hooks mode supports Codex's combined definition/content hashes, trusts the optional session-start hook, and reports stale or unverifiable trust as inactive. Legacy single-hash Codex versions remain supported.
- **0.4.15:** Codex names each ModelWarden hook in its hook review and while it runs ("ModelWarden: checking this tool call" and the like) instead of "Unnamed hook". Codex asks you to trust the hooks once more after this update.
- **0.4.14:** a terminal workspace's automated wake/status header (its "New for …" line) never takes one of the three earlier-request slots, so a run of them cannot push your latest request out of the judge's view.
- **0.4.13:** a typed `modelwarden: heuristics-only [time]` line switches the session to Heuristics only: ModelWarden's hard rules still block, its judge is off for the session; `modelwarden: on` ends it.
- **0.4.12:** hooks-mode `status` counts hooks you trusted by hand in Codex with the same hashes as enabled (`trust_source: "config"`; the managed block shows `"managed"`). Before, it reported hooks off although Codex ran them.
- **0.4.10:** a licence warning from ModelWarden (an upcoming cutoff, an update needed) is shown to you as a Codex system message on the tool-call hook and once at session start (`GET /v1/license-warning`); it never reaches the model or the permission reason. Licence refusal codes this version does not know, such as `update_required`, pass through the MCP tools unchanged.
### Password re-entry (0.4.9)

The ModelWarden owner can pick dashboard actions that need the dashboard
password again (Config → Advanced → Password re-entry), such as deleting
provider items or turning the kill switch on or off. An API token, this tool's
included, can never perform a picked action. Since 0.4.9 the management tools
report it as `password_reentry_required` ("The owner requires the dashboard
password for this action"), not as a bad token or a stale revision. Ask the
owner to do that action on the dashboard. Nothing is picked unless the owner
picks it, and no other action changes.

## Catalog capabilities and limits

ModelWarden projects authenticated model metadata into the Codex catalog:

- text, image, audio, tool, parallel-tool, verbosity, and search support;
- the current context window, with a conservative 128,000-token ChatGPT
  subscription fallback when authenticated discovery is temporarily
  unavailable;
- exact API reasoning levels, keeping `xhigh` and `max` separate;
- **Ultra** only when the model advertises API `max` plus Codex multi-agent
  support; Ultra remains Codex orchestration metadata and literal `ultra` is
  never sent as upstream `reasoning.effort`;
- **Fast** only when the route advertises the `priority` service tier; and
- only capabilities shared by all participating bindings of a composite route.

The proxy applies the selected binding's exact reasoning translation and a
conservative context check at request time. It rejects provably impossible
requests before dispatch, such as a forwarded output reserve larger than the
binding's context window. A maximum that ModelWarden removes during final
transport normalization does not exclude that binding. Tokenizer-uncertain
input estimates remain eligible, and an authoritative upstream context
rejection can fail over to another binding.

Refresh replaces only the validated managed catalog. It never changes the
selected route or effort. If a refreshed catalog no longer contains the
selection, status reports `selected_available: false` and leaves the product
choice to the user.

## Background refresh and process coordination

Each plugin MCP process starts a lightweight coordinator after setup. Desktop
and CLI instances sharing a `CODEX_HOME` contend for one protected
`worker.lock`, so only one process refreshes at a time. Another live process
takes over if the coordinator exits.

At startup, the coordinator checks whether refresh is due. While an MCP
process remains alive, it checks again at the configured interval and applies
bounded exponential retry timing during an outage. A successful refresh resets
the retry state. No daemon remains after all plugin MCP processes exit; the
next start performs any overdue check.

Codex reads its model catalog at process startup. Open a new CLI process or
fully restart the desktop app to consume a changed catalog.

## Credentials and endpoints

The repository package defaults to:

```text
http://127.0.0.1:3758
```

The Routing-page download replaces that package-local default with the current
ModelWarden listener. Override it in the environment that launches Codex when
needed:

```text
env MODELWARDEN_BASE_URL=https://modelwarden.example codex
```

This one-command environment syntax works in fish, Bash and zsh. Rerun route
setup or the chosen hooks mode in that environment to save its endpoint;
changing a launcher environment does not rewrite an existing profile or hooks
state by itself.

For an authenticated ModelWarden catalog and inference endpoint, provide
exactly one of `MODELWARDEN_CLIENT_API_KEY` or
`MODELWARDEN_CLIENT_API_KEY_FILE` in the environment. A file-based launch avoids
putting the key value into a terminal command:

```text
env MODELWARDEN_CLIENT_API_KEY_FILE=/absolute/path/to/client-key codex
```

When `MODELWARDEN_CLIENT_API_KEY_FILE` is set, it must name a regular,
non-symlink file owned by the Codex user and inaccessible to group and other
users (for example, mode `0600`). The standalone `modelwarden-status.sh`
helper enforces these file constraints; they do not apply to the inline
`MODELWARDEN_CLIENT_API_KEY` value.

Setup copies the value to `$CODEX_HOME/modelwarden/client-api-key` with mode
`0600`. The generated auth helper has mode `0700` and returns the value only
to Codex's provider-auth subprocess. Rerun setup with a new credential to
replace it. Run setup with `--disable-auth` and no client-credential environment
variable to remove it.

Hooks use an existing managed `client-api-key`, or store a key supplied by
`MODELWARDEN_CLIENT_API_KEY` when hooks mode is enabled. Hooks-only setup does
not import `MODELWARDEN_CLIENT_API_KEY_FILE`. If enabling hooks without a route
profile on an authenticated listener, provide the key through the process
environment; never paste it into a Codex prompt or command arguments.

Administrator diagnostics use separate authority:

```text
env MODELWARDEN_ADMIN_BEARER_FILE=/absolute/path/to/admin-token codex
```

The inference credential and administrator bearer must remain distinct. Do not
place either value in prompts, plugin files, captured output, or command
arguments.

For an SSH tunnel, set all deployment-specific values and run:

```text
env MODELWARDEN_VPS_KEY=/absolute/path/to/key MODELWARDEN_VPS_HOST=modelwarden.example MODELWARDEN_VPS_USER=user scripts/modelwarden-vps-tunnel.sh
```

The package contains no deployment host, username, or private-key default.

## Diagnostics

Six bounded diagnostic MCP tools are available:

- `modelwarden_health` reads public process health.
- `modelwarden_models` reads the public model and route catalog.
- `modelwarden_provider_status` reads routes and cached provider health with
  administrator authority.
- `modelwarden_entitlements` reads entitlement status with administrator
  authority.
- `modelwarden_audit_recent` reads a bounded recent audit page with
  administrator authority.
- `modelwarden_errors_recent` reads a bounded recent error page with
  administrator authority.

The MCP process uses standard-library Python, bounds request time and response
size, redacts credentials, and writes only JSON-RPC on stdout. Protected tools
never substitute the inference credential for administrator authority.

The shell helper performs a smaller read-only health and public-model check:

```bash
scripts/modelwarden-status.sh
```

The standalone catalog helper previews the Codex projection without changing
configuration:

```bash
python3 scripts/modelwarden-codex-models.py \
  --base-url "$MODELWARDEN_BASE_URL" \
  --api-key-env MODELWARDEN_CLIENT_API_KEY
```

## Reversibility and conflict handling

The dedicated profile and provider block are protected by stored content
hashes. Setup, selection, refresh, activation, deactivation, and uninstall use
bounded locks, validate before writing, and roll back every managed file if a
later step fails.

Activation captures the root values that exist at that moment. Deactivation
restores them only when the current root values and managed provider block
still match the activation record. If another program or the user edits a
managed root key while active, the controller stops with `config_conflict`
instead of guessing or overwriting that edit. Unrelated root settings are
preserved.

Uninstall first deactivates an active profile, then removes only an unchanged,
plugin-owned profile and managed artifacts. `auth.json`, native model cache,
approval settings, unrelated providers, other plugins, and ModelWarden
configuration are outside its write scope. Timestamped recovery copies and
empty coordination directories can remain as recovery evidence.

The direct OpenAI-compatible API path through ModelWarden remains independent
of this plugin. Use inert owned fixtures for safety tests and establish proxy
decision and audit truth separately from a dashboard row or catalog response.
