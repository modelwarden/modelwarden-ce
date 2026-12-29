---
description: Force a ModelWarden model-list sync into ZCode now (bypasses the 1h cache), then report hook health
---

Run the ModelWarden ZCode sync plugin manually with the cache bypassed, then report its health.

Steps:

1. Locate the newest installed copy of the sync script:

   ```bash
   ls -1d ~/.zcode/cli/plugins/cache/*/modelwarden-zcode/*/hooks/sync-models.mjs 2>/dev/null | sort -V | tail -1
   ```

   If that glob is empty, fall back to the repo copy at
   `modelwarden-binary/modelwarden/plugins/zcode_plugin/modelwarden-zcode/hooks/sync-models.mjs`
   (workspace root).

2. Run it with the forced flag (the script never writes to stdout; diagnostics go to
   stderr and `~/.cache/modelwarden-zcode/last-run.log`):

   ```bash
   node <script-path> --force
   ```

3. Report health to the user:
   - The mtime of `~/.cache/modelwarden-zcode/last-run.log` and its last 5 lines
     (`tail -5 ~/.cache/modelwarden-zcode/last-run.log`). An mtime older than ~7 days
     means the SessionStart hook is not firing (plugin disabled, hook-schema breakage,
     or dead distribution).
   - The current model count on the modelwarden provider:
     `jq '.provider | to_entries | map(select(.value.name == "modelwarden")) | .[0].value.models | length' ~/.zcode/v2/config.json`

Caveat: `--force` also CLEARS a latched `SCHEMA-DRIFT` state (writes re-enabled).
If the log showed `SCHEMA-DRIFT` before this run, the smoke suite
(`tests/zcode_plugin_smoke/run_smoke.sh`) should be re-run — say so in the summary.

Notes for the user-visible summary: changes take effect for the next session (the
current session's picker may already be loaded); `SCHEMA-DRIFT` or `AMBIGUOUS` lines
in the log need attention — see the plugin README.
