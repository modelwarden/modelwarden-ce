---
description: Refresh the ModelWarden model list in ZCode and report sync and hook health
---

Refresh the model list using the sync script bundled with the enabled
ModelWarden ZCode plugin. This is a manual workflow; do not assume a source
checkout exists or that the newest cached copy is the one ZCode has enabled.

1. Locate the script for the enabled plugin version. Use one of these known
   locations after checking that the file exists:

   - In the marketplace folder installed by the user:
     `<marketplace-folder>/modelwarden-zcode/hooks/sync-models.mjs`.
   - If ZCode supplies `ZCODE_PLUGIN_ROOT` for this command:
     `<ZCODE_PLUGIN_ROOT>/hooks/sync-models.mjs`.
   - In the installed versioned cache:
     `~/.zcode/cli/plugins/cache/<marketplace>/modelwarden-zcode/<version>/hooks/sync-models.mjs`.
     Match the enabled plugin's marketplace and version; do not select a
     different cached version just because it sorts last.
   - If the user has a Free source checkout:
     `<source-root>/plugins/zcode_plugin/modelwarden-zcode/hooks/sync-models.mjs`,
     where `<source-root>` is the directory containing that workspace's
     `Cargo.toml`.

   `~` means the user's home directory on this machine. If none of these
   locations exists, report that the installed/bundled sync script could not
   be found and that the plugin must be installed or its folder located.
   Do not invent a repository path, download another script or run a guessed
   command. Node.js must be available to the process running the script.

2. Read the existing sync log before forcing an update. Its directory is
   `$XDG_CACHE_HOME/modelwarden-zcode` when `XDG_CACHE_HOME` is set, otherwise
   `~/.cache/modelwarden-zcode`. The log is `last-run.log` in that directory.
   If it reports `SCHEMA-DRIFT` or `AMBIGUOUS`, explain that state and resolve
   compatibility or duplicate-provider ambiguity before using `--force`.
   A forced refresh clears the schema-drift guard; it is not a compatibility
   check.

3. Check parsing and schema survival with the selected script:

   ```text
   node "<script-path>" --check
   ```

   This does not change ZCode's configuration. It can contact the configured
   proxy and append diagnostic logs. Inspect the resulting log entry; an
   exit code of zero alone does not prove success because this sync script
   also exits zero after reporting a failure.

4. If the script was found and the check shows no unresolved ambiguity or
   schema drift, refresh with the cache bypassed:

   ```text
   node "<script-path>" --force
   ```

   The script keeps stdout empty; diagnostics go to stderr and the sync log.
   Inspect the new log entries and report whether it fetched a fresh catalog,
   used a cached/stale fallback, changed models, or refused to write. Do not
   present a stale fallback as a fresh successful fetch.

5. Report a redacted health summary:

   - The script's source and enabled plugin version, and whether Node.js was
     available. Never print credentials, environment values, credential-file
     contents or the complete ZCode configuration.
   - The latest log timestamp and relevant outcome, with sensitive details
     removed. An old log can mean an idle session, a disabled hook or a broken
     install; age alone does not prove which one.
   - The number of models in the matching `modelwarden` provider in
     `~/.zcode/v2/config.json`. If multiple providers match, report ambiguity
     rather than silently choosing the first.
   - Changes are consumed by the next ZCode session. Ask the user to start a
     new session if the current picker was already loaded.

A populated model picker confirms catalog sync only. To check PreToolUse,
use the plugin README's harmless tool-call Audit verification with allowed
logging enabled. This command does not run that check or prove that every
hook is firing.
