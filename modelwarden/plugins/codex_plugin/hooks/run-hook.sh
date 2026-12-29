#!/bin/sh
# ModelWarden Codex plugin: hook launcher.
#
# CANARY: Canonical source is crates/dashboard/assets/codex-plugin/.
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

json_escape() {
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

# Tri-state return: 0 = managed hooks present, 1 = confirmed absent, 2 = indeterminate/error (R5-11).
config_has_codex_hooks() {
  if [ -L "$config_toml" ]; then
    return 2
  fi
  if [ ! -e "$config_toml" ]; then
    return 1
  fi
  if [ ! -f "$config_toml" ] || [ ! -r "$config_toml" ]; then
    return 2
  fi
  _cfg_bytes=0
  while IFS= read -r _cfg_line || [ -n "$_cfg_line" ]; do
    _cfg_bytes=$((_cfg_bytes + ${#_cfg_line} + 1))
    [ "$_cfg_bytes" -gt 1048576 ] && return 2
    case "$_cfg_line" in
      '# BEGIN MODELWARDEN CODEX HOOKS'* | *'modelwarden-codex@modelwarden-codex-local'*)
        return 0
        ;;
    esac
  done <"$config_toml" || return 2
  return 1
}

# Strict top-level JSON `"fail_open": true` scanner using POSIX shell builtins only (R6-9).
# Does NOT latch fail_open=true until the entire object validates cleanly (last value wins,
# rejects oversize/unclosed strings/nonzero final depth/read errors).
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
  _fo_result=false
  _fo_saw_fo=0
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
            if [ "$_fo_key" = "fail_open" ]; then
              return 1
            fi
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
            if [ "$_fo_key" = "fail_open" ]; then
              [ "$_fo_saw_fo" -eq 1 ] && return 1
              _fo_saw_fo=1
              case "$_fo_val" in
                true) _fo_result=true ;;
                false) _fo_result=false ;;
                *) return 1 ;;
              esac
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
            [ "$_fo_key" = "fail_open" ] && return 1
            _fo_key=""
            _fo_val=""
            _fo_expect_val=0
          fi
          ;;
        '}')
          if [ "$_fo_depth" -eq 1 ] && [ "$_fo_expect_val" -eq 1 ] && [ -n "$_fo_val" ]; then
            if [ "$_fo_key" = "fail_open" ]; then
              [ "$_fo_saw_fo" -eq 1 ] && return 1
              _fo_saw_fo=1
              case "$_fo_val" in
                true) _fo_result=true ;;
                false) _fo_result=false ;;
                *) return 1 ;;
              esac
            fi
          fi
          _fo_depth=$((_fo_depth - 1))
          [ "$_fo_depth" -lt 0 ] && return 1
          _fo_key=""
          _fo_val=""
          _fo_expect_colon=0
          _fo_expect_val=0
          ;;
        '[')
          _fo_depth=$((_fo_depth + 1))
          if [ "$_fo_depth" -gt 1 ] && [ "$_fo_expect_val" -eq 1 ]; then
            [ "$_fo_key" = "fail_open" ] && return 1
            _fo_key=""
            _fo_val=""
            _fo_expect_val=0
          fi
          ;;
        ']')
          _fo_depth=$((_fo_depth - 1))
          [ "$_fo_depth" -lt 0 ] && return 1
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
            if [ "$_fo_key" = "fail_open" ]; then
              [ "$_fo_saw_fo" -eq 1 ] && return 1
              _fo_saw_fo=1
              case "$_fo_val" in
                true) _fo_result=true ;;
                false) _fo_result=false ;;
                *) return 1 ;;
              esac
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
  done <"$1" || return 1
  if [ "$_fo_in_str" -ne 0 ] || [ "$_fo_depth" -ne 0 ]; then
    return 1
  fi
  fail_open="$_fo_result"
  return 0
}

if [ -L "$state" ] || { [ -e "$state" ] && [ ! -f "$state" ]; }; then
  if [ "$hook" = "pre-tool-use" ] && [ "$fail_open" = false ]; then
    deny "ModelWarden could not check this tool call (hooks.json is not a regular file), so it is blocked (fail-closed)."
  fi
  exit 0
fi

if [ ! -f "$state" ]; then
  config_has_codex_hooks
  cfg_rc=$?
  if [ "$cfg_rc" -eq 0 ] || [ "$cfg_rc" -eq 2 ]; then
    if [ "$hook" = "pre-tool-use" ] && [ "$fail_open" = false ]; then
      if [ "$cfg_rc" -eq 2 ]; then
        deny "ModelWarden could not check this tool call (hooks.json is missing and config.toml could not be verified), so it is blocked (fail-closed)."
      else
        deny "ModelWarden could not check this tool call (hooks.json is missing while Codex hooks are enabled), so it is blocked (fail-closed)."
      fi
    fi
    exit 0
  fi
  exit 0
fi

if [ "$fail_open" = false ]; then
  if [ ! -O "$state" ] || [ ! -r "$state" ]; then
    fail_open=false
  else
    if ! parse_top_level_fail_open "$state"; then
      fail_open=false
    fi
  fi
fi

if ! command -v python3 >/dev/null 2>&1; then
  if [ "$hook" = "pre-tool-use" ] && [ "$fail_open" = false ]; then
    deny "ModelWarden could not check this tool call (python3 is not on PATH), so it is blocked (fail-closed)."
  fi
  exit 0
fi

max_out_bytes=8388608
tmp_out=""
if command -v mktemp >/dev/null 2>&1 && command -v head >/dev/null 2>&1; then
  tmp_out=$(mktemp "${TMPDIR:-/tmp}/mw-codex-hook.XXXXXX" 2>/dev/null) || tmp_out=""
fi
if [ -n "$tmp_out" ]; then
  trap 'rm -f "$tmp_out"' EXIT INT TERM
  python3 "$dir/modelwarden_hook.py" "$hook" >"$tmp_out"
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
  out=$(python3 "$dir/modelwarden_hook.py" "$hook")
  status=$?
fi

if [ "$status" -ne 0 ] && [ "$hook" = "pre-tool-use" ] && [ "$fail_open" = false ]; then
  deny "ModelWarden could not check this tool call (the hook script failed), so it is blocked (fail-closed)."
  exit 0
fi
if [ -n "$out" ]; then
  printf '%s\n' "$out"
fi
exit 0
