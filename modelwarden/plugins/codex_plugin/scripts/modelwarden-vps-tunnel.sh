#!/usr/bin/env bash
set -euo pipefail

KEY="${MODELWARDEN_VPS_KEY:-}"
HOST="${MODELWARDEN_VPS_HOST:-}"
USER_NAME="${MODELWARDEN_VPS_USER:-}"
LOCAL_PORT="${MODELWARDEN_LOCAL_PORT:-3758}"
REMOTE_PORT="${MODELWARDEN_REMOTE_PORT:-3758}"
CONNECT_TIMEOUT="${MODELWARDEN_SSH_CONNECT_TIMEOUT_SECONDS:-10}"

usage() {
    cat >&2 <<'EOF'
Usage: set MODELWARDEN_VPS_KEY, MODELWARDEN_VPS_HOST, and
MODELWARDEN_VPS_USER, then run modelwarden-vps-tunnel.sh.

Optional: MODELWARDEN_LOCAL_PORT, MODELWARDEN_REMOTE_PORT, and
MODELWARDEN_SSH_CONNECT_TIMEOUT_SECONDS.
EOF
}

if [[ -z "$KEY" || -z "$HOST" || -z "$USER_NAME" ]]; then
    usage
    exit 2
fi

case "$LOCAL_PORT" in
    ''|*[!0-9]*) printf '%s\n' 'MODELWARDEN_LOCAL_PORT must be numeric.' >&2; exit 2 ;;
esac
case "$REMOTE_PORT" in
    ''|*[!0-9]*) printf '%s\n' 'MODELWARDEN_REMOTE_PORT must be numeric.' >&2; exit 2 ;;
esac
case "$CONNECT_TIMEOUT" in
    ''|*[!0-9]*) printf '%s\n' 'MODELWARDEN_SSH_CONNECT_TIMEOUT_SECONDS must be numeric.' >&2; exit 2 ;;
esac
if (( LOCAL_PORT < 1 || LOCAL_PORT > 65535 || REMOTE_PORT < 1 || REMOTE_PORT > 65535 || CONNECT_TIMEOUT < 1 )); then
    printf '%s\n' 'Tunnel ports must be 1-65535 and the timeout must be positive.' >&2
    exit 2
fi

exec ssh -i "$KEY" \
  -o "ConnectTimeout=$CONNECT_TIMEOUT" \
  -o ExitOnForwardFailure=yes \
  -N \
  -L "$LOCAL_PORT:127.0.0.1:$REMOTE_PORT" \
  "$USER_NAME@$HOST"
