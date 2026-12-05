#!/usr/bin/env bash
set -euo pipefail

PLUGIN_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ENV_HELPER="$PLUGIN_DIR/scripts/modelwarden-env.sh"
STATUS_HELPER="$PLUGIN_DIR/scripts/modelwarden-status.sh"
FIXTURE="$PLUGIN_DIR/tests/status_fixture.py"
TEST_DIR="$(mktemp -d "${TMPDIR:-/tmp}/modelwarden-codex-plugin-tests.XXXXXX")"
fixture_pid=""

cleanup() {
    if [[ -n "$fixture_pid" ]]; then
        kill "$fixture_pid" 2>/dev/null || true
        wait "$fixture_pid" 2>/dev/null || true
    fi
    rm -rf "$TEST_DIR"
}
trap cleanup EXIT

fail() {
    printf 'FAIL: %s\n' "$1" >&2
    exit 1
}

start_fixture() {
    local mode="$1"
    local expected_auth="${2:-}"
    local ready="$TEST_DIR/$mode.ready"
    MODELWARDEN_FIXTURE_MODE="$mode" \
        MODELWARDEN_FIXTURE_EXPECTED_AUTH="$expected_auth" \
        python3 "$FIXTURE" --ready-file "$ready" &
    fixture_pid=$!
    for _ in {1..100}; do
        if [[ -s "$ready" ]]; then
            FIXTURE_PORT="$(cat "$ready")"
            return 0
        fi
        sleep 0.01
    done
    fail "fixture did not start for mode $mode"
}

stop_fixture() {
    kill "$fixture_pid" 2>/dev/null || true
    wait "$fixture_pid" 2>/dev/null || true
    fixture_pid=""
}

# Direct exports must keep shell metacharacters as data and never execute them.
marker="$TEST_DIR/metachar-marker"
evil_base='http://127.0.0.1:3758/$(touch${IFS}'"$marker"')'
evil_key='$(touch${IFS}'"$marker"')'
captured="$(
    MODELWARDEN_BASE_URL="$evil_base" \
    MODELWARDEN_CLIENT_API_KEY="$evil_key" \
    bash -c 'source "$1"; printf "%s\n%s\n" "$OPENAI_BASE_URL" "$OPENAI_API_KEY"' \
    _ "$ENV_HELPER"
)"
[[ ! -e "$marker" ]] || fail 'environment helper executed metacharacter input'
grep -Fq "$evil_key" <<<"$captured" || fail 'environment helper did not preserve the API key as data'

# Executing the helper must give source-only guidance and never print a key.
secret='fixture-secret-do-not-print'
key_file="$TEST_DIR/client-key"
printf '%s\n' "$secret" >"$key_file"
chmod 600 "$key_file"
if direct_output="$(MODELWARDEN_CLIENT_API_KEY="$secret" "$ENV_HELPER" 2>&1)"; then
    fail 'environment helper unexpectedly succeeded when executed directly'
fi
if grep -Fq "$secret" <<<"$direct_output"; then
    fail 'environment helper printed the API key in direct-execution guidance'
fi

start_fixture normal
normal_output="$(
    MODELWARDEN_BASE_URL="http://127.0.0.1:$FIXTURE_PORT" \
    MODELWARDEN_CLIENT_API_KEY="$secret" \
    "$STATUS_HELPER" 2>&1
)" || fail 'normal status check failed'
grep -Fq '[health] ok' <<<"$normal_output" || fail 'normal health result missing'
grep -Fq '"id": "general"' <<<"$normal_output" || fail 'general model missing from sanitized catalog'
if grep -Fq "$secret" <<<"$normal_output"; then
    fail 'status output disclosed the API key'
fi
stop_fixture

start_fixture non200
non200_output="$TEST_DIR/non200.out"
if MODELWARDEN_BASE_URL="http://127.0.0.1:$FIXTURE_PORT" \
    MODELWARDEN_CLIENT_API_KEY="$secret" "$STATUS_HELPER" >"$non200_output" 2>&1; then
    fail 'non-200 status check unexpectedly succeeded'
fi
if grep -Fq "$secret" "$non200_output"; then
    fail 'non-200 status output disclosed the API key'
fi
stop_fixture

start_fixture malformed
malformed_output="$TEST_DIR/malformed.out"
if MODELWARDEN_BASE_URL="http://127.0.0.1:$FIXTURE_PORT" \
    MODELWARDEN_CLIENT_API_KEY="$secret" "$STATUS_HELPER" >"$malformed_output" 2>&1; then
    fail 'malformed catalog check unexpectedly succeeded'
fi
grep -Fq 'invalid catalog response' "$malformed_output" || fail 'malformed catalog was not reported'
stop_fixture

start_fixture redirect
if MODELWARDEN_BASE_URL="http://127.0.0.1:$FIXTURE_PORT" "$STATUS_HELPER" >"$TEST_DIR/redirect.out" 2>&1; then
    fail '302 with healthy-looking JSON was accepted as a healthy endpoint'
fi
stop_fixture

start_fixture reflection "Bearer $secret"
reflection_output="$(MODELWARDEN_BASE_URL="http://127.0.0.1:$FIXTURE_PORT" MODELWARDEN_CLIENT_API_KEY_FILE="$key_file" "$STATUS_HELPER" 2>&1)" || fail 'file-backed reflection fixture failed'
if grep -Fq "$secret" <<<"$reflection_output"; then
    fail 'file-backed catalog reflection disclosed the API key'
fi
grep -Fq '"id": "[redacted]"' <<<"$reflection_output" || fail 'file-backed credential was not used for catalog redaction'
if grep -Fq "$key_file" <<<"$reflection_output"; then
    fail 'file-backed credential path was disclosed'
fi
stop_fixture

start_fixture normal
ambiguous_output="$TEST_DIR/ambiguous.out"
if MODELWARDEN_BASE_URL="http://127.0.0.1:$FIXTURE_PORT" \
    MODELWARDEN_CLIENT_API_KEY="$secret" \
    MODELWARDEN_CLIENT_API_KEY_FILE="$key_file" \
    "$STATUS_HELPER" >"$ambiguous_output" 2>&1; then
    fail 'direct-plus-file credential configuration unexpectedly succeeded'
fi
grep -Fq 'must not both be set' "$ambiguous_output" || fail 'credential ambiguity was not reported'
if grep -Fq "$secret" "$ambiguous_output" || grep -Fq "$key_file" "$ambiguous_output"; then
    fail 'credential ambiguity output disclosed a secret or path'
fi
stop_fixture

invalid_ref="$TEST_DIR"$'\n'
invalid_ref_output="$TEST_DIR/invalid-ref.out"
if MODELWARDEN_BASE_URL="http://127.0.0.1:1" \
    MODELWARDEN_CLIENT_API_KEY_FILE="$invalid_ref" \
    "$STATUS_HELPER" >"$invalid_ref_output" 2>&1; then
    fail 'control-tainted credential file reference unexpectedly succeeded'
fi
grep -Fq 'MODELWARDEN_CLIENT_API_KEY_FILE is invalid' "$invalid_ref_output" || fail 'invalid credential file reference was not rejected'
if grep -Fq "$TEST_DIR" "$invalid_ref_output"; then
    fail 'invalid credential file reference disclosed its path'
fi

directory_key="$TEST_DIR/client-key-directory"
mkdir "$directory_key"
directory_output="$TEST_DIR/directory.out"
if MODELWARDEN_BASE_URL="http://127.0.0.1:1" \
    MODELWARDEN_CLIENT_API_KEY_FILE="$directory_key" \
    "$STATUS_HELPER" >"$directory_output" 2>&1; then
    fail 'non-regular credential file unexpectedly succeeded'
fi
grep -Fq 'could not be read or is invalid' "$directory_output" || fail 'non-regular credential file was not rejected'
if grep -Fq "$directory_key" "$directory_output"; then
    fail 'non-regular credential file path was disclosed'
fi

symlink_key="$TEST_DIR/client-key-symlink"
ln -s "$key_file" "$symlink_key"
symlink_output="$TEST_DIR/symlink.out"
if MODELWARDEN_BASE_URL="http://127.0.0.1:1" \
    MODELWARDEN_CLIENT_API_KEY_FILE="$symlink_key" \
    "$STATUS_HELPER" >"$symlink_output" 2>&1; then
    fail 'symlinked credential file unexpectedly succeeded'
fi
grep -Fq 'could not be read or is invalid' "$symlink_output" || fail 'symlinked credential file was not rejected'
if grep -Fq "$secret" "$symlink_output" || grep -Fq "$symlink_key" "$symlink_output"; then
    fail 'symlinked credential file output disclosed a secret or path'
fi

public_key="$TEST_DIR/public-key"
printf '%s\n' "$secret" >"$public_key"
chmod 644 "$public_key"
public_output="$TEST_DIR/public.out"
if MODELWARDEN_BASE_URL="http://127.0.0.1:1" \
    MODELWARDEN_CLIENT_API_KEY_FILE="$public_key" \
    "$STATUS_HELPER" >"$public_output" 2>&1; then
    fail 'credential file with group/world permissions unexpectedly succeeded'
fi
grep -Fq 'could not be read or is invalid' "$public_output" || fail 'credential file with group/world permissions was not rejected'
if grep -Fq "$secret" "$public_output" || grep -Fq "$public_key" "$public_output"; then
    fail 'permission failure output disclosed a secret or path'
fi

oversized_key="$TEST_DIR/oversized-key"
python3 -c 'from pathlib import Path; Path(__import__("sys").argv[1]).write_bytes(b"A" * (16 * 1024 + 1))' "$oversized_key"
oversized_output="$TEST_DIR/oversized.out"
if MODELWARDEN_BASE_URL="http://127.0.0.1:1" \
    MODELWARDEN_CLIENT_API_KEY_FILE="$oversized_key" \
    "$STATUS_HELPER" >"$oversized_output" 2>&1; then
    fail 'oversized credential file unexpectedly succeeded'
fi
grep -Fq 'could not be read or is invalid' "$oversized_output" || fail 'oversized credential file was not rejected'
if grep -Fq "$oversized_key" "$oversized_output"; then
    fail 'oversized credential file path was disclosed'
fi

start_fixture timeout
timeout_output="$TEST_DIR/timeout.out"
if MODELWARDEN_BASE_URL="http://127.0.0.1:$FIXTURE_PORT" \
    MODELWARDEN_CLIENT_API_KEY="$secret" \
    MODELWARDEN_CONNECT_TIMEOUT_SECONDS=1 \
    MODELWARDEN_REQUEST_TIMEOUT_SECONDS=1 \
    timeout 5s "$STATUS_HELPER" >"$timeout_output" 2>&1; then
    fail 'timeout status check unexpectedly succeeded'
fi
grep -Fq 'unavailable' "$timeout_output" || fail 'timeout was not reported as unavailable'

printf '%s\n' 'PASS: Codex plugin helper controls'
