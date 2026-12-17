#!/bin/sh
# ModelWarden Antigravity plugin: hook launcher.
#
#
# Turns a missing Node.js or a crashed PreToolUse script into an explicit
# Antigravity deny (`{"decision":"deny","reason":"..."}`) unless
# MODELWARDEN_FAIL_OPEN is set. Uses only shell builtins so it works with an
# empty PATH.

hook="$1"
dir="${0%/*}"
[ "$dir" = "$0" ] && dir=.

fail_open=false
case "${MODELWARDEN_FAIL_OPEN:-}" in
  1|true|TRUE|True|yes|YES|Yes|on|ON|On) fail_open=true ;;
esac

deny() {
  printf '{"decision":"deny","reason":"%s"}\n' "$1"
}

if ! command -v node >/dev/null 2>&1; then
  if [ "$hook" = "pre-tool-use" ] && [ "$fail_open" = false ]; then
    deny "ModelWarden could not check this tool call (Node.js is not on PATH), so it is blocked (fail-closed)."
  elif [ "$hook" = "pre-invocation" ] || [ "$hook" = "stop" ]; then
    printf '{}\n'
  fi
  exit 0
fi

out=$(node "$dir/$hook.mjs")
status=$?
if [ "$status" -ne 0 ]; then
  if [ "$hook" = "pre-tool-use" ] && [ "$fail_open" = false ]; then
    deny "ModelWarden could not check this tool call (the hook script failed), so it is blocked (fail-closed)."
  elif [ "$hook" = "pre-invocation" ] || [ "$hook" = "stop" ]; then
    printf '{}\n'
  fi
  exit 0
fi
if [ -n "$out" ]; then
  printf '%s\n' "$out"
fi
exit 0
