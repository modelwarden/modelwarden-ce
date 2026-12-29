#!/bin/sh
# ModelWarden Antigravity plugin: hook launcher.
#
# CANARY: Canonical source is crates/dashboard/assets/agy-plugin/.
#
# Turns a missing Node.js or a crashed PreToolUse script into an explicit
# Antigravity deny (`{"decision":"deny","reason":"..."}`) unless
# MODELWARDEN_FAIL_OPEN is set. Uses only shell builtins so it works with an
# empty PATH.

hook="${1:-}"
dir="${0%/*}"
[ "$dir" = "$0" ] && dir=.

case "$hook" in
  session-start|pre-invocation|pre-tool-use|tool-outcome|stop) ;;
  *)
    printf '%s\n' '[modelwarden] unknown AGY hook selector' >&2
    exit 2
    ;;
esac

fail_open=false
case "${MODELWARDEN_FAIL_OPEN:-}" in
  1|true|TRUE|True|yes|YES|Yes|on|ON|On) fail_open=true ;;
esac

json_escape() {
  _MW_IN="$1"
  _MW_OUT=""
  _MW_TAB=$(printf '\t')
  _MW_CR=$(printf '\r')
  _MW_BS=$(printf '\b')
  _MW_FF=$(printf '\f')
  _MW_NL='
'
  while [ -n "$_MW_IN" ]; do
    _MW_REST="${_MW_IN#?}"
    _MW_CH="${_MW_IN%"$_MW_REST"}"
    _MW_IN="$_MW_REST"
    case "$_MW_CH" in
      \\) _MW_OUT="${_MW_OUT}\\\\" ;;
      \") _MW_OUT="${_MW_OUT}\\\"" ;;
      "$_MW_TAB") _MW_OUT="${_MW_OUT}\\t" ;;
      "$_MW_CR") _MW_OUT="${_MW_OUT}\\r" ;;
      "$_MW_BS") _MW_OUT="${_MW_OUT}\\b" ;;
      "$_MW_FF") _MW_OUT="${_MW_OUT}\\f" ;;
      "$_MW_NL") _MW_OUT="${_MW_OUT}\\n" ;;
      *) _MW_OUT="${_MW_OUT}${_MW_CH}" ;;
    esac
  done
  printf '%s' "$_MW_OUT"
}

deny() {
  _MW_ESC=$(json_escape "$1")
  printf '{"decision":"deny","reason":"%s"}\n' "$_MW_ESC"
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
