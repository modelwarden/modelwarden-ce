#!/usr/bin/env bash

# Source this file in the shell that will run the client. It intentionally
# does not print shell code: command substitution/eval would expose the API
# credential and turn untrusted values into shell input.
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    case "${1:-}" in
        -h|--help)
            printf '%s\n' \
                'Usage: source modelwarden-env.sh' \
                'Set MODELWARDEN_BASE_URL and MODELWARDEN_CLIENT_API_KEY first.' \
                'The helper exports OPENAI_BASE_URL and OPENAI_API_KEY in the current shell.' \
                'Do not use eval or command substitution with this helper.' >&2
            exit 0
            ;;
        *)
            printf '%s\n' \
                'This helper must be sourced so credentials are never printed as shell code.' \
                'Usage: source modelwarden-env.sh' >&2
            exit 2
            ;;
    esac
fi

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
if ! PACKAGED_BASE_URL="$(python3 "$SCRIPT_DIR/modelwarden_defaults.py")"; then
    printf '%s\n' 'Could not read the packaged ModelWarden endpoint.' >&2
    return 2
fi
BASE_URL="${MODELWARDEN_BASE_URL:-$PACKAGED_BASE_URL}"
API_KEY="${MODELWARDEN_CLIENT_API_KEY:-}"

case "$BASE_URL" in
    http://*|https://*) ;;
    *)
        printf '%s\n' 'MODELWARDEN_BASE_URL must start with http:// or https://.' >&2
        return 2
        ;;
esac

case "$BASE_URL" in
    *$'\r'*|*$'\n'*|*[[:space:]]*)
        printf '%s\n' 'MODELWARDEN_BASE_URL must not contain whitespace or newlines.' >&2
        return 2
        ;;
esac
if ! python3 - "$BASE_URL" <<'PY'
import re, sys
from urllib.parse import urlsplit
raw = sys.argv[1]
p = urlsplit(raw)
try:
    _ = p.port
except ValueError:
    raise SystemExit(1)
if p.scheme not in {"http", "https"} or not p.hostname:
    raise SystemExit(1)
if p.username is not None or p.password is not None or p.query or p.fragment:
    raise SystemExit(1)
if p.scheme == "http":
    h = p.hostname.lower().strip("[]").rstrip(".")
    parts = h.split(".")
    is_v4_loop = (
        len(parts) == 4
        and all(re.fullmatch(r"0|[1-9][0-9]{0,2}", x) and int(x) <= 255 for x in parts)
        and parts[0] == "127"
    )
    if h not in {"localhost", "::1"} and not is_v4_loop:
        raise SystemExit(1)
PY
then
    printf '%s\n' 'MODELWARDEN_BASE_URL must use https:// (or loopback http://) with no userinfo, query, or fragment.' >&2
    return 2
fi

case "$API_KEY" in
    *$'\r'*|*$'\n'*)
        printf '%s\n' 'MODELWARDEN_CLIENT_API_KEY must not contain newlines.' >&2
        return 2
        ;;
esac

BASE_URL="${BASE_URL%/}"
if [[ "$BASE_URL" == */v1 ]]; then
    OPENAI_BASE_URL="$BASE_URL"
else
    OPENAI_BASE_URL="$BASE_URL/v1"
fi

# These assignments are direct shell values; metacharacters in the source
# environment remain data and cannot become commands.
export OPENAI_BASE_URL
export OPENAI_API_KEY="$API_KEY"
