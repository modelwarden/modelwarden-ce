#!/bin/sh
# ModelWarden Codex plugin: hook launcher.
#
#
# Codex lets a tool call run when a hook exits 1, crashes or cannot start. This
# launcher therefore turns a missing Python, tampered/missing hooks.json while
# Codex hooks remain configured, or a crashed PreToolUse script into an explicit
# deny unless fail_open is set. Until hooks mode has been enabled (neither
# hooks.json nor the managed Codex hooks block in config.toml), it exits silently.
# It parses state with POSIX shell builtins only, so a missing external utility
# on PATH can never flip the fail policy.

hook="$1"
dir="${0%/*}"
[ "$dir" = "$0" ] && dir=.

deny() {
  printf '{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"%s"}}\n' "$1"
}

fail_open=false
case "${MODELWARDEN_HOOKS_FAIL_OPEN:-}" in
  [1]|[tT][rR][uU][eE]|[yY][eE][sS]|[oO][nN]) fail_open=true ;;
esac

# With neither CODEX_HOME nor HOME the state file cannot be located. The hook only runs
# once hooks mode was enabled (Codex ignores untrusted hooks), so block rather than guess.
if [ -z "${CODEX_HOME:-}" ] && [ -z "${HOME:-}" ]; then
  if [ "$hook" = "pre-tool-use" ] && [ "$fail_open" = false ]; then
    deny "ModelWarden could not check this tool call (neither CODEX_HOME nor HOME is set), so it is blocked (fail-closed)."
  fi
  exit 0
fi

home="${CODEX_HOME:-$HOME/.codex}"
state="$home/modelwarden/hooks.json"
config_toml="$home/config.toml"

config_has_codex_hooks() {
  [ ! -L "$config_toml" ] && [ -f "$config_toml" ] && [ -r "$config_toml" ] || return 1
  _cfg_bytes=0
  while IFS= read -r _cfg_line || [ -n "$_cfg_line" ]; do
    _cfg_bytes=$((_cfg_bytes + ${#_cfg_line} + 1))
    [ "$_cfg_bytes" -gt 1048576 ] && return 1
    case "$_cfg_line" in
      '# BEGIN MODELWARDEN CODEX HOOKS'* | *'modelwarden-codex@modelwarden-codex-local'*)
        return 0
        ;;
    esac
  done <"$config_toml"
  return 1
}

# Strict top-level JSON `"fail_open": true` scanner using POSIX shell builtins only.
# Rejects values inside strings, nested objects/arrays, non-boolean `"true"`, and oversized files.
parse_top_level_fail_open() {
  _fo_cr="$(printf '\r')"
  _fo_depth=0
  _fo_in_str=0
  _fo_esc=0
  _fo_key=""
  _fo_cur=""
  _fo_expect_colon=0
  _fo_expect_val=0
  _fo_val=""
  _fo_bytes=0
  while IFS= read -r _fo_line || [ -n "$_fo_line" ]; do
    _fo_bytes=$((_fo_bytes + ${#_fo_line} + 1))
    [ "$_fo_bytes" -gt 65536 ] && return 1
    _fo_rest="${_fo_line} "
    while [ -n "$_fo_rest" ]; do
      _fo_c="${_fo_rest%"${_fo_rest#?}"}"
      _fo_rest="${_fo_rest#?}"
      if [ "$_fo_in_str" -eq 1 ]; then
        if [ "$_fo_esc" -eq 1 ]; then
          _fo_esc=0
          if [ "$_fo_depth" -eq 1 ] && [ "$_fo_expect_colon" -eq 0 ] && [ "$_fo_expect_val" -eq 0 ]; then
            _fo_cur="${_fo_cur}\\${_fo_c}"
          fi
        elif [ "$_fo_c" = "\\" ]; then
          _fo_esc=1
        elif [ "$_fo_c" = '"' ]; then
          _fo_in_str=0
          if [ "$_fo_depth" -eq 1 ] && [ "$_fo_expect_val" -eq 0 ]; then
            _fo_key="$_fo_cur"
            _fo_expect_colon=1
          elif [ "$_fo_depth" -eq 1 ] && [ "$_fo_expect_val" -eq 1 ]; then
            _fo_key=""
            _fo_expect_val=0
          fi
          _fo_cur=""
        else
          if [ "$_fo_depth" -eq 1 ] && [ "$_fo_expect_colon" -eq 0 ] && [ "$_fo_expect_val" -eq 0 ]; then
            _fo_cur="${_fo_cur}${_fo_c}"
          fi
        fi
        continue
      fi
      case "$_fo_c" in
        ' '|"	"|"$_fo_cr")
          if [ "$_fo_expect_val" -eq 1 ] && [ -n "$_fo_val" ]; then
            if [ "$_fo_key" = "fail_open" ] && [ "$_fo_val" = "true" ]; then
              fail_open=true
            fi
            _fo_key=""
            _fo_val=""
            _fo_expect_val=0
          fi
          ;;
        '"')
          _fo_in_str=1
          _fo_cur=""
          ;;
        '{')
          _fo_depth=$((_fo_depth + 1))
          if [ "$_fo_depth" -gt 1 ] && [ "$_fo_expect_val" -eq 1 ]; then
            _fo_key=""
            _fo_val=""
            _fo_expect_val=0
          fi
          ;;
        '}')
          if [ "$_fo_depth" -eq 1 ] && [ "$_fo_expect_val" -eq 1 ] && [ -n "$_fo_val" ]; then
            if [ "$_fo_key" = "fail_open" ] && [ "$_fo_val" = "true" ]; then
              fail_open=true
            fi
          fi
          _fo_depth=$((_fo_depth - 1))
          _fo_key=""
          _fo_val=""
          _fo_expect_colon=0
          _fo_expect_val=0
          ;;
        '[')
          _fo_depth=$((_fo_depth + 1))
          if [ "$_fo_depth" -gt 1 ] && [ "$_fo_expect_val" -eq 1 ]; then
            _fo_key=""
            _fo_val=""
            _fo_expect_val=0
          fi
          ;;
        ']')
          _fo_depth=$((_fo_depth - 1))
          ;;
        ':')
          if [ "$_fo_depth" -eq 1 ] && [ "$_fo_expect_colon" -eq 1 ]; then
            _fo_expect_colon=0
            _fo_expect_val=1
            _fo_val=""
          fi
          ;;
        ',')
          if [ "$_fo_depth" -eq 1 ] && [ "$_fo_expect_val" -eq 1 ]; then
            if [ "$_fo_key" = "fail_open" ] && [ "$_fo_val" = "true" ]; then
              fail_open=true
            fi
            _fo_key=""
            _fo_val=""
            _fo_expect_val=0
          fi
          _fo_expect_colon=0
          ;;
        *)
          if [ "$_fo_depth" -eq 1 ] && [ "$_fo_expect_val" -eq 1 ]; then
            _fo_val="${_fo_val}${_fo_c}"
          fi
          ;;
      esac
    done
  done <"$1"
}

if [ -L "$state" ] || { [ -e "$state" ] && [ ! -f "$state" ]; }; then
  if [ "$hook" = "pre-tool-use" ] && [ "$fail_open" = false ]; then
    deny "ModelWarden could not check this tool call (hooks.json is not a regular file), so it is blocked (fail-closed)."
  fi
  exit 0
fi

if [ ! -f "$state" ]; then
  if config_has_codex_hooks; then
    if [ "$hook" = "pre-tool-use" ] && [ "$fail_open" = false ]; then
      deny "ModelWarden could not check this tool call (hooks.json is missing while Codex hooks are enabled), so it is blocked (fail-closed)."
    fi
    exit 0
  fi
  exit 0
fi

if [ "$fail_open" = false ] && [ -r "$state" ]; then
  parse_top_level_fail_open "$state"
fi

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
