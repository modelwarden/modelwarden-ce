#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
if ! PACKAGED_BASE_URL="$(python3 "$SCRIPT_DIR/modelwarden_defaults.py")"; then
    printf '%s\n' 'Could not read the packaged ModelWarden endpoint.' >&2
    exit 2
fi
BASE_URL="${MODELWARDEN_BASE_URL:-$PACKAGED_BASE_URL}"
API_KEY="${MODELWARDEN_CLIENT_API_KEY:-}"
API_KEY_FILE="${MODELWARDEN_CLIENT_API_KEY_FILE:-}"
CONNECT_TIMEOUT="${MODELWARDEN_CONNECT_TIMEOUT_SECONDS:-3}"
REQUEST_TIMEOUT="${MODELWARDEN_REQUEST_TIMEOUT_SECONDS:-10}"

if [[ -n "$API_KEY" && -n "$API_KEY_FILE" ]]; then
    printf '%s\n' 'MODELWARDEN_CLIENT_API_KEY and MODELWARDEN_CLIENT_API_KEY_FILE must not both be set.' >&2
    exit 2
fi

if [[ -n "$API_KEY_FILE" ]]; then
    case "$API_KEY_FILE" in
        *$'\r'*|*$'\n'*|*[[:cntrl:]]*)
            printf '%s\n' 'MODELWARDEN_CLIENT_API_KEY_FILE is invalid.' >&2
            exit 2
            ;;
    esac
    if ! API_KEY="$(python3 - "$API_KEY_FILE" <<'PY'
import os
import stat
import sys

MAX_CREDENTIAL_BYTES = 16 * 1024
fd = None

try:
    nofollow = getattr(os, "O_NOFOLLOW", None)
    if nofollow is None:
        raise OSError
    flags = os.O_RDONLY | nofollow | getattr(os, "O_CLOEXEC", 0)
    fd = os.open(sys.argv[1], flags)
    metadata = os.fstat(fd)
    if not stat.S_ISREG(metadata.st_mode):
        raise OSError
    if metadata.st_uid != os.geteuid():
        raise OSError
    if not metadata.st_mode & stat.S_IRUSR:
        raise OSError
    if metadata.st_mode & (stat.S_IRWXG | stat.S_IRWXO):
        raise OSError
    chunks = []
    remaining = MAX_CREDENTIAL_BYTES + 1
    while remaining:
        chunk = os.read(fd, remaining)
        if not chunk:
            break
        chunks.append(chunk)
        remaining -= len(chunk)
    raw = b"".join(chunks)
    if len(raw) > MAX_CREDENTIAL_BYTES:
        raise ValueError
    value = raw.decode("utf-8").strip()
    encoded = value.encode("ascii")
    if not value or len(encoded) > MAX_CREDENTIAL_BYTES:
        raise ValueError
    if any(byte <= 0x20 or byte == 0x7F for byte in encoded):
        raise ValueError
except (OSError, UnicodeError, ValueError, IndexError):
    raise SystemExit(1)
finally:
    if fd is not None:
        try:
            os.close(fd)
        except OSError:
            pass

sys.stdout.write(value)
PY
)"; then
        printf '%s\n' 'MODELWARDEN_CLIENT_API_KEY_FILE could not be read or is invalid.' >&2
        exit 2
    fi
fi

case "$BASE_URL" in
    http://*|https://*) ;;
    *)
        printf '%s\n' 'MODELWARDEN_BASE_URL must start with http:// or https.' >&2
        exit 2
        ;;
esac
case "$BASE_URL" in
    *$'\r'*|*$'\n'*|*[[:space:]]*)
        printf '%s\n' 'MODELWARDEN_BASE_URL must not contain whitespace or newlines.' >&2
        exit 2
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
    exit 2
fi
case "$API_KEY" in
    *$'\r'*|*$'\n'*)
        printf '%s\n' 'MODELWARDEN_CLIENT_API_KEY must not contain newlines.' >&2
        exit 2
        ;;
esac
case "$CONNECT_TIMEOUT" in
    ''|*[!0-9]*)
        printf '%s\n' 'MODELWARDEN_CONNECT_TIMEOUT_SECONDS must be a positive integer.' >&2
        exit 2
        ;;
esac
case "$REQUEST_TIMEOUT" in
    ''|*[!0-9]*)
        printf '%s\n' 'MODELWARDEN_REQUEST_TIMEOUT_SECONDS must be a positive integer.' >&2
        exit 2
        ;;
esac
if (( CONNECT_TIMEOUT < 1 || REQUEST_TIMEOUT < 1 )); then
    printf '%s\n' 'ModelWarden status timeouts must be positive.' >&2
    exit 2
fi

BASE_URL="${BASE_URL%/}"
if [[ "$BASE_URL" == */v1 ]]; then
    BASE_URL="${BASE_URL%/v1}"
fi

TEMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/modelwarden-status.XXXXXX")"
trap 'rm -rf "$TEMP_DIR"' EXIT

CURL_ARGS=(
    --silent
    --show-error
    --fail
    --connect-timeout "$CONNECT_TIMEOUT"
    --max-time "$REQUEST_TIMEOUT"
    --header 'Accept: application/json'
)

fetch_json() {
    local endpoint="$1"
    local output="$2"
    local errors="$3"
    local status_code
    if [[ -n "$API_KEY" ]]; then
        # R5-13: keep Authorization header out of curl argv via -K - stdin config.
        local escaped_key="${API_KEY//\\/\\\\}"
        escaped_key="${escaped_key//\"/\\\"}"
        status_code="$(printf 'header = "Authorization: Bearer %s"\n' "$escaped_key" \
            | curl --disable --config - "${CURL_ARGS[@]}" --max-filesize 1048576 \
                --output "$output" --write-out '%{http_code}' "$BASE_URL/$endpoint" 2>"$errors")" || return 1
    else
        status_code="$(curl --disable "${CURL_ARGS[@]}" --max-filesize 1048576 \
            --output "$output" --write-out '%{http_code}' "$BASE_URL/$endpoint" 2>"$errors")" || return 1
    fi
    [[ "$status_code" == 200 ]]
}

validate_health() {
    python3 - "$1" <<'PY'
import json
import os
import sys

try:
    with open(sys.argv[1], encoding="utf-8") as handle:
        payload = json.load(handle)
except (OSError, ValueError, RecursionError):
    raise SystemExit(1)

raise SystemExit(0 if isinstance(payload, dict) and payload.get("status") == "ok" else 1)
PY
}

print_models_summary() {
    python3 - "$1" <<'PY'
import json
import os
import sys

try:
    with open(sys.argv[1], encoding="utf-8") as handle:
        payload = json.load(handle)
except (OSError, ValueError, RecursionError):
    raise SystemExit(1)

if not isinstance(payload, dict) or payload.get("object") != "list":
    raise SystemExit(1)
entries = payload.get("data")
if not isinstance(entries, list):
    raise SystemExit(1)

models = []
for entry in entries:
    if not isinstance(entry, dict):
        raise SystemExit(1)
    model_id = entry.get("id")
    if not isinstance(model_id, str) or not model_id.strip():
        raise SystemExit(1)
    secret = os.environ.get("MODELWARDEN_STATUS_REDACTION_KEY", "")
    redact = lambda value: value.replace(secret, "[redacted]") if secret else value
    summary = {"id": redact(model_id)}
    for key in ("owned_by", "name"):
        value = entry.get(key)
        if isinstance(value, str) and value:
            summary[key] = redact(value)
    if isinstance(entry.get("reasoning"), bool):
        summary["reasoning"] = entry["reasoning"]
    models.append(summary)

json.dump(
    {"object": "list", "model_count": len(models), "models": models},
    sys.stdout,
    ensure_ascii=True,
    indent=2,
)
print()
PY
}

printf '%s\n' 'ModelWarden status (read-only)'
health_file="$TEMP_DIR/health.json"
health_errors="$TEMP_DIR/health.err"
models_file="$TEMP_DIR/models.json"
models_errors="$TEMP_DIR/models.err"
status=0

if fetch_json 'health' "$health_file" "$health_errors" && validate_health "$health_file"; then
    printf '%s\n' '[health] ok'
else
    printf '%s\n' '[health] unavailable or invalid response' >&2
    status=1
fi

if fetch_json 'v1/models' "$models_file" "$models_errors"; then
    if printf '%s\n' '[models]' && MODELWARDEN_STATUS_REDACTION_KEY="$API_KEY" print_models_summary "$models_file"; then
        :
    else
        printf '%s\n' '[models] invalid catalog response' >&2
        status=1
    fi
else
    printf '%s\n' '[models] unavailable or non-200 response' >&2
    status=1
fi

exit "$status"
