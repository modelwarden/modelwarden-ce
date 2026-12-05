#!/bin/sh
# ModelWarden Codex plugin: hook launcher.
#
#
# Codex lets a tool call run when a hook exits 1, crashes or cannot start. This
# launcher therefore turns a missing Python or a crashed PreToolUse script into an
# explicit deny unless fail_open is set, once hooks mode has been enabled. Until then
# (no hooks.json state file) it exits silently: a hook that is not enabled has no
# opinion. It reads the state with shell builtins only, so a missing grep cannot flip the policy.

hook="$1"
dir="${0%/*}"
[ "$dir" = "$0" ] && dir=.

# With neither CODEX_HOME nor HOME the state file cannot be located. The hook only runs
# once hooks mode was enabled (Codex ignores untrusted hooks), so block rather than guess.
if [ -z "${CODEX_HOME:-}" ] && [ -z "${HOME:-}" ]; then
  if [ "$hook" = "pre-tool-use" ]; then
    printf '%s\n' '{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"ModelWarden could not check this tool call (neither CODEX_HOME nor HOME is set), so it is blocked (fail-closed)."}}'
  fi
  exit 0
fi

home="${CODEX_HOME:-$HOME/.codex}"
state="$home/modelwarden/hooks.json"
[ -f "$state" ] || exit 0

fail_open=false
while IFS= read -r line || [ -n "$line" ]; do
  case "$line" in
    *'"fail_open": true'* | *'"fail_open":true'*) fail_open=true ;;
  esac
done <"$state"

deny() {
  printf '{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"%s"}}\n' "$1"
}

if ! command -v python3 >/dev/null 2>&1; then
  if [ "$hook" = "pre-tool-use" ] && [ "$fail_open" = false ]; then
    deny "ModelWarden could not check this tool call (python3 is not on PATH), so it is blocked (fail-closed)."
  fi
  exit 0
fi

out=$(python3 "$dir/modelwarden_hook.py" "$hook")
status=$?
if [ "$status" -ne 0 ] && [ "$hook" = "pre-tool-use" ] && [ "$fail_open" = false ]; then
  deny "ModelWarden could not check this tool call (the hook script failed), so it is blocked (fail-closed)."
  exit 0
fi
if [ -n "$out" ]; then
  printf '%s\n' "$out"
fi
exit 0
