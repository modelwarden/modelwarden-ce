#!/bin/sh
# ModelWarden Claude Code plugin: hook launcher.
#
#
# Claude Code lets a tool call run when a hook exits non-zero (other than 2),
# crashes or cannot start. This launcher therefore turns a missing Node.js or
# a crashed PreToolUse script into an explicit deny unless fail_open is set.
# It uses only shell builtins so it works with an empty PATH.

hook="$1"
dir="${0%/*}"
[ "$dir" = "$0" ] && dir=.

# Codex supplies current code/data paths and matching CLAUDE_PLUGIN_* aliases.
# A Claude child replaces its data path even when the code path is shared, so
# parent CODEX_* / CLAUDECODE markers and code paths alone cannot prove Codex.
# This guard precedes the Node lookup and stdin consumption, including with an
# empty PATH. Keep it aligned with common.mjs:isCodexHook.
codex_plugin_root="${PLUGIN_ROOT:-}"
claude_plugin_root="${CLAUDE_PLUGIN_ROOT:-}"
codex_plugin_data="${PLUGIN_DATA:-}"
claude_plugin_data="${CLAUDE_PLUGIN_DATA:-}"
if [ -n "$codex_plugin_root" ] && [ -n "$codex_plugin_data" ] &&
   [ -n "$claude_plugin_data" ] &&
   [ "${codex_plugin_data%/}" = "${claude_plugin_data%/}" ]; then
  current_plugin_root=$(CDPATH= cd "$dir/.." 2>/dev/null && pwd -P)
  if [ "${codex_plugin_root%/}" = "${claude_plugin_root%/}" ] ||
     [ "${codex_plugin_root%/}" = "${current_plugin_root%/}" ]; then
    exit 0
  fi
fi

fail_open=false
case "${CLAUDE_PLUGIN_OPTION_FAIL_OPEN:-}" in
  1|true|TRUE|True|yes|YES|on|ON) fail_open=true ;;
esac

deny() {
  printf '{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"%s"}}\n' "$1"
}

# A marked PermissionRequest (ModelWarden's own ask) that crashed exits 3.
deny_permission() {
  printf '{"hookSpecificOutput":{"hookEventName":"PermissionRequest","decision":{"behavior":"deny","message":"%s","interrupt":false}}}\n' "$1"
}

if ! command -v node >/dev/null 2>&1; then
  if [ "$hook" = "pre-tool-use" ] && [ "$fail_open" = false ]; then
    deny "ModelWarden could not check this tool call (Node.js is not on PATH), so it is blocked (fail-closed)."
  fi
  exit 0
fi

out=$(node "$dir/$hook.mjs")
status=$?
if [ "$status" -eq 3 ] && [ "$hook" = "permission-request" ]; then
  deny_permission "ModelWarden could not hold this confirmation (the hook script failed); denied."
  exit 0
fi
if [ "$status" -ne 0 ] && [ "$hook" = "pre-tool-use" ] && [ "$fail_open" = false ]; then
  deny "ModelWarden could not check this tool call (the hook script failed), so it is blocked (fail-closed)."
  exit 0
fi
if [ -n "$out" ]; then
  printf '%s\n' "$out"
fi
exit 0
