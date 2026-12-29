#!/bin/sh
# ModelWarden Claude Code plugin: hook launcher.
#
# CANARY: Canonical source is crates/dashboard/assets/claude-code-plugin/.
#
# Claude Code lets a tool call run when a hook exits non-zero (other than 2),
# crashes or cannot start. This launcher therefore turns a missing Node.js or
# a crashed PreToolUse script into an explicit deny unless fail_open is set.
# It uses only shell builtins so it works with an empty PATH.

hook="$1"
case "$hook" in
  pre-tool-use|permission-request|session-start|tool-outcome|prompt-expansion|stop) ;;
  *) exit 0 ;;
esac
dir="${0%/*}"
[ "$dir" = "$0" ] && dir=.

# Codex supplies current code/data paths and matching CLAUDE_PLUGIN_* aliases.
# When Claude Code is running (CLAUDECODE is non-empty), ambient/spoofed
# CODEX_* / PLUGIN_* variables must NEVER silence Claude Code hooks.
# Only genuine Codex compatibility invocations (CLAUDECODE unset/empty AND an
# active Codex runtime marker + matching code/data paths) exit 0 silently.
# This guard precedes the Node lookup and stdin consumption, including with an
# empty PATH. Keep it aligned with common.mjs:isCodexHook.
codex_plugin_root="${PLUGIN_ROOT:-}"
claude_plugin_root="${CLAUDE_PLUGIN_ROOT:-}"
codex_plugin_data="${PLUGIN_DATA:-}"
claude_plugin_data="${CLAUDE_PLUGIN_DATA:-}"
has_codex_marker=false
if [ -z "${CLAUDECODE:-}" ]; then
  if [ -n "${CODEX_THREAD_ID:-}" ] || [ -n "${CODEX_SANDBOX:-}" ] ||
     [ -n "${CODEX_INTERNAL_ORIGINATOR_OVERRIDE:-}" ]; then
    has_codex_marker=true
  fi
fi
if [ "$has_codex_marker" = true ] &&
   [ -n "$codex_plugin_root" ] && [ -n "$codex_plugin_data" ] &&
   [ -n "$claude_plugin_data" ] &&
   [ "${codex_plugin_data%/}" = "${claude_plugin_data%/}" ]; then
  current_plugin_root=$(CDPATH= cd "$dir/.." 2>/dev/null && pwd -P)
  if { [ -n "$claude_plugin_root" ] && [ "${codex_plugin_root%/}" = "${claude_plugin_root%/}" ]; } ||
     [ "${codex_plugin_root%/}" = "${current_plugin_root%/}" ]; then
    exit 0
  fi
fi

fail_open=false
case "${CLAUDE_PLUGIN_OPTION_FAIL_OPEN:-}" in
  1|true|TRUE|True|yes|YES|on|ON) fail_open=true ;;
esac

json_escape() {
  # Escape backslash, double quote, and control characters for fixed/safe reasons.
  _s="$1"
  _out=""
  while [ -n "$_s" ]; do
    _rest="${_s#?}"
    _ch="${_s%"$_rest"}"
    case "$_ch" in
      \\) _out="${_out}\\\\" ;;
      \") _out="${_out}\\\"" ;;
      *) _out="${_out}${_ch}" ;;
    esac
    _s="$_rest"
  done
  printf '%s' "$_out"
}

deny() {
  printf '{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"%s"}}\n' "$(json_escape "$1")"
}

# A marked PermissionRequest (ModelWarden's own ask) that crashed exits 3.
deny_permission() {
  printf '{"hookSpecificOutput":{"hookEventName":"PermissionRequest","decision":{"behavior":"deny","message":"%s","interrupt":false}}}\n' "$(json_escape "$1")"
}

block_prompt() {
  printf '{"decision":"block","reason":"%s"}\n' "$(json_escape "$1")"
}

has_fail_closed_redaction() {
  _root=""
  if [ -n "${CLAUDE_PLUGIN_DATA:-}" ] && [ "${CLAUDE_PLUGIN_DATA#/}" != "$CLAUDE_PLUGIN_DATA" ]; then
    _root="$CLAUDE_PLUGIN_DATA"
  elif [ -n "${XDG_STATE_HOME:-}" ] && [ "${XDG_STATE_HOME#/}" != "$XDG_STATE_HOME" ]; then
    _root="${XDG_STATE_HOME}/modelwarden-cc"
  elif [ -n "${HOME:-}" ]; then
    _root="${HOME}/.local/state/modelwarden-cc"
  fi
  [ -n "$_root" ] || return 1
  _dir="${_root}/output-redaction"
  [ -d "$_dir" ] || return 1
  for _f in "$_dir"/*.json; do
    [ -e "$_f" ] || continue
    [ -L "$_f" ] && return 0
    [ -r "$_f" ] || return 0
    while IFS= read -r _line || [ -n "$_line" ]; do
      case "$_line" in
        *'"fail_closed"'*) return 0 ;;
      esac
    done <"$_f" 2>/dev/null || return 0
  done
  return 1
}

if ! command -v node >/dev/null 2>&1; then
  if [ "$hook" = "pre-tool-use" ] && [ "$fail_open" = false ]; then
    deny "ModelWarden could not check this tool call (Node.js is not on PATH), so it is blocked (fail-closed)."
  elif [ "$hook" = "permission-request" ] && [ "$fail_open" = false ]; then
    deny_permission "ModelWarden could not hold this confirmation (Node.js is not on PATH); denied."
  elif [ "$hook" = "prompt-expansion" ]; then
    block_prompt "ModelWarden could not process this command (Node.js is not on PATH); nothing changed."
  elif [ "$hook" = "tool-outcome" ] && has_fail_closed_redaction; then
    block_prompt "ModelWarden output redaction failed closed (Node.js is not on PATH)."
  fi
  exit 0
fi

max_out_bytes=8388608
tmp_out=""
if command -v mktemp >/dev/null 2>&1 && command -v head >/dev/null 2>&1; then
  tmp_out=$(mktemp "${TMPDIR:-/tmp}/mw-cc-hook.XXXXXX" 2>/dev/null) || tmp_out=""
fi
if [ -n "$tmp_out" ]; then
  trap 'rm -f "$tmp_out"' EXIT INT TERM
  node "$dir/$hook.mjs" >"$tmp_out"
  status=$?
  out_size=$(wc -c <"$tmp_out" 2>/dev/null | tr -d ' ')
  if [ -n "$out_size" ] && [ "$out_size" -gt "$max_out_bytes" ] 2>/dev/null; then
    out=""
    status=1
  else
    out=$(head -c "$max_out_bytes" "$tmp_out")
  fi
  rm -f "$tmp_out"
  trap - EXIT INT TERM
else
  out=$(node "$dir/$hook.mjs")
  status=$?
fi

if [ "$hook" = "permission-request" ] && { [ "$status" -eq 3 ] || { [ "$status" -ne 0 ] && [ "$fail_open" = false ]; }; }; then
  deny_permission "ModelWarden could not hold this confirmation (the hook script failed); denied."
  exit 0
fi
if [ "$status" -ne 0 ] && [ "$hook" = "pre-tool-use" ] && [ "$fail_open" = false ]; then
  deny "ModelWarden could not check this tool call (the hook script failed), so it is blocked (fail-closed)."
  exit 0
fi
if [ "$status" -ne 0 ] && [ "$hook" = "prompt-expansion" ]; then
  block_prompt "ModelWarden could not process this command (the hook script failed); nothing changed."
  exit 0
fi
if [ "$status" -ne 0 ] && [ "$hook" = "tool-outcome" ] && has_fail_closed_redaction; then
  block_prompt "ModelWarden output redaction failed closed (the hook script failed)."
  exit 0
fi
if [ -n "$out" ]; then
  printf '%s\n' "$out"
fi
exit 0
