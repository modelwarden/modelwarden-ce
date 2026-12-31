#!/usr/bin/env python3
"""ModelWarden diagnostics and narrow Codex-side controls for Codex MCP.

The server exposes a small fixed diagnostic surface plus explicit controls
that write only the plugin's managed Codex profile, catalog, selection, and
refresh state. Desktop/root activation and native restoration are separate
atomic actions. The
inference credential is used only for the public model catalog; protected
dashboard data requires a separately configured administrator bearer.  This
module uses only the Python standard library so it can run from a plugin
checkout without installing a package.

The process speaks newline-delimited JSON-RPC on stdin/stdout.  Diagnostics
and credentials never go to stdout; protocol errors are represented as JSON
objects rather than printed text.
"""

from __future__ import annotations

import http.client
import hashlib
import io
import json
import math
import os
import re
import secrets
import socket
import ssl
import sys
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping
from urllib.parse import ParseResult, quote, urlencode, urlsplit, urlunsplit

import modelwarden_codex


LATEST_PROTOCOL_VERSION = "2025-11-25"
SUPPORTED_PROTOCOL_VERSIONS = (
    LATEST_PROTOCOL_VERSION,
    "2025-06-18",
    "2025-03-26",
    "2024-11-05",
    "2024-10-07",
)
SERVER_NAME = "modelwarden-codex"
SERVER_VERSION = "0.4.25"
MCP_HARNESS_HEADER = "X-ModelWarden-Mcp-Harness"
DEFAULT_HARNESS = "codex"
HARNESS_ID_PATTERN = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
_CLI_HARNESS: str | None = None
DEFAULT_BASE_URL = modelwarden_codex.DEFAULT_BASE_URL
MAX_RESPONSE_BYTES = 256 * 1024
MAX_RESULT_BYTES = 96 * 1024
MAX_STDIN_MESSAGE_BYTES = 128 * 1024
MAX_JSON_DEPTH = 32
MAX_JSON_NODES = 4096
TOOL_DEADLINE_SECONDS = 29.0
MAX_LIMIT = 50
DEFAULT_LIMIT = 20
MAX_CREDENTIAL_BYTES = 16 * 1024
MAX_STRING_BYTES = 2048
MAX_MANAGEMENT_STRING_BYTES = 256
MAX_MANAGEMENT_ITEMS = 50
MAX_MANAGEMENT_PATTERN_TIERS = 50
MAX_MANAGEMENT_RESPONSE_BYTES = 128 * 1024
MAX_U64 = (1 << 64) - 1
MAX_U32 = (1 << 32) - 1
MAX_PROVIDER_REFS = 512
HEALTH_POLL_INTERVAL_SECONDS = 0.05
REVISION_PATTERN = re.compile(r"^[0-9a-f]{64}$")
ACTION_ID_PATTERN = re.compile(r"^[A-Za-z0-9._~:-]{1,128}$")
OPAQUE_REF_PATTERN = re.compile(r"^[A-Za-z0-9_-]{16,128}$")
ALIAS_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")

MANAGEMENT_SNAPSHOT_PATH = "/admin/api/v1/management/snapshot"
MANAGEMENT_PREVIEW_PATH = "/admin/api/v1/management/preview"
MANAGEMENT_APPLY_PATH = "/admin/api/v1/management/apply"
MANAGEMENT_ACTION_PATH = "/admin/api/v1/management/actions/{}"
APPROVAL_PENDING_PATH = "/admin/api/v1/approvals/pending"
CREDENTIALS_STATUS_PATH = "/admin/api/v1/credentials"
PROVIDER_HEALTH_PATH = "/admin/api/v1/providers/health"
CONFIG_MUTATION_OPERATIONS = {
    "route_bindings",
    "route_order",
    "alias_set",
    "alias_delete",
    "heuristics_tuning",
    "judge_settings",
    "judge_chain",
    "credentials_reload",
}
NON_COMMITTED_APPLY_OPERATIONS = {"approval_decide", "provider_health_refresh"}
MANAGEMENT_OPERATIONS = CONFIG_MUTATION_OPERATIONS | NON_COMMITTED_APPLY_OPERATIONS


SENSITIVE_EXACT_KEYS = {
    "api_key",
    "apikey",
    "auth",
    "authorization",
    "bearer",
    "client_secret",
    "credential",
    "credentials",
    "credential_value",
    "key",
    "password",
    "private_key",
    "refresh_token",
    "access_token",
    "secret",
    "token",
    "token_value",
}
SENSITIVE_KEY_SUFFIXES = (
    "_api_key",
    "_password",
    "_secret",
    "_token",
)
SAFE_TOKEN_METRIC_KEYS = {
    "token_generation",
    "token_count",
    "input_tokens",
    "output_tokens",
    "cached_tokens",
    "reasoning_tokens",
    "cache_creation_input_tokens",
    "cache_read_input_tokens",
}


_BACKGROUND_LOCK = threading.Lock()
_BACKGROUND_THREAD: threading.Thread | None = None
_APPROVAL_REFS: dict[str, dict[str, Any]] = {}
_APPROVAL_REFS_LOCK = threading.Lock()
_PREVIEW_BINDINGS: dict[str, dict[str, Any]] = {}
_PREVIEW_BINDINGS_LOCK = threading.Lock()
SENSITIVE_TEXT = re.compile(
    r"(?i)(\b(?:api[_ -]?key|authorization|credential|password|secret|token)\b\s*[:=]\s*)([^\s,;]+)"
)
BEARER_TEXT = re.compile(r"(?i)(\bbearer\s+)([^\s,;]+)")


class McpFailure(Exception):
    """An expected, safe-to-return failure category."""

    def __init__(self, code: str, message: str, **details: Any) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.details = details


@dataclass(frozen=True)
class Settings:
    base_url: ParseResult
    client_api_key: str | None
    admin_bearer: str | None
    connect_timeout: float
    request_timeout: float


@dataclass(frozen=True)
class HttpJson:
    status: int
    path: str
    value: Any


def _read_secret_file(name: str, env_name: str) -> str | None:
    path_text = os.environ.get(env_name, "")
    if not path_text:
        return None
    if any(ord(char) < 32 for char in path_text):
        raise McpFailure("configuration_error", f"{name} file reference is invalid")
    try:
        with open(path_text, "rb") as handle:
            raw = handle.read(MAX_CREDENTIAL_BYTES + 1)
    except OSError as error:
        # Do not return the path or the operating-system message; either may
        # reveal a user directory or other sensitive configuration.
        raise McpFailure("configuration_error", f"{name} file could not be read") from error
    if len(raw) > MAX_CREDENTIAL_BYTES:
        raise McpFailure("configuration_error", f"{name} file is too large")
    try:
        value = raw.decode("utf-8")
    except UnicodeDecodeError as error:
        raise McpFailure("configuration_error", f"{name} file is not UTF-8") from error
    value = value.strip()
    if not value:
        raise McpFailure("configuration_error", f"{name} is empty")
    return value


def _credential(name: str, env_name: str, file_env_name: str) -> str | None:
    direct = os.environ.get(env_name)
    from_file = _read_secret_file(name, file_env_name)
    if direct and from_file:
        raise McpFailure("configuration_error", f"{name} has two configured sources")
    value = direct or from_file
    if value:
        try:
            encoded = value.encode("ascii")
        except UnicodeEncodeError as error:
            raise McpFailure("configuration_error", f"{name} is not valid for an HTTP bearer header") from error
        if len(encoded) > MAX_CREDENTIAL_BYTES or any(byte <= 0x20 or byte == 0x7F for byte in encoded):
            raise McpFailure("configuration_error", f"{name} is invalid for an HTTP bearer header")
    return value


def _http_bearer(name: str, value: str | None) -> str:
    if not value:
        raise McpFailure("configuration_error", f"{name} is not configured")
    try:
        encoded = value.encode("ascii")
    except UnicodeEncodeError as error:
        raise McpFailure("configuration_error", f"{name} is not valid for an HTTP bearer header") from error
    if len(encoded) > MAX_CREDENTIAL_BYTES or any(byte <= 0x20 or byte == 0x7F for byte in encoded):
        raise McpFailure("configuration_error", f"{name} is invalid for an HTTP bearer header")
    return value


def _timeout(env_name: str, default: float) -> float:
    raw = os.environ.get(env_name)
    if raw is None or not raw.strip():
        return default
    try:
        value = float(raw)
    except ValueError as error:
        raise McpFailure("configuration_error", f"{env_name} is invalid") from error
    if not math.isfinite(value) or value <= 0 or value > 30:
        raise McpFailure("configuration_error", f"{env_name} is outside the allowed range")
    return value


def _tool_deadline_seconds() -> float:
    raw = os.environ.get("MODELWARDEN_MCP_TOOL_DEADLINE_SECONDS")
    if raw is None or not raw.strip():
        return TOOL_DEADLINE_SECONDS
    try:
        value = float(raw)
    except ValueError as error:
        raise McpFailure("configuration_error", "MODELWARDEN_MCP_TOOL_DEADLINE_SECONDS is invalid") from error
    if not math.isfinite(value) or value <= 0 or value > TOOL_DEADLINE_SECONDS:
        raise McpFailure("configuration_error", "MODELWARDEN_MCP_TOOL_DEADLINE_SECONDS is outside the allowed range")
    return value


def _harness_id() -> str:
    raw = _CLI_HARNESS if _CLI_HARNESS is not None else os.environ.get("MODELWARDEN_MCP_HARNESS", "")
    candidate = raw.strip().lower() if raw and raw.strip() else DEFAULT_HARNESS
    if not HARNESS_ID_PATTERN.fullmatch(candidate):
        raise McpFailure("configuration_error", "MODELWARDEN_MCP_HARNESS is invalid")
    return candidate


def _is_loopback_host(hostname: str) -> bool:
    host = hostname.lower().strip("[]").rstrip(".")
    if host in {"localhost", "::1"}:
        return True
    parts = host.split(".")
    if (
        len(parts) == 4
        and all(re.fullmatch(r"0|[1-9][0-9]{0,2}", p) and int(p) <= 255 for p in parts)
        and parts[0] == "127"
    ):
        return True
    return False


def _base_url() -> ParseResult:
    raw = os.environ.get("MODELWARDEN_BASE_URL", DEFAULT_BASE_URL).strip()
    if not raw or any(ord(char) < 32 for char in raw):
        raise McpFailure("configuration_error", "MODELWARDEN_BASE_URL is invalid")
    parsed = urlsplit(raw)
    try:
        hostname = parsed.hostname
        parsed.port
    except ValueError as error:
        raise McpFailure("configuration_error", "MODELWARDEN_BASE_URL has an invalid host or port") from error
    if parsed.scheme not in {"http", "https"} or not hostname:
        raise McpFailure("configuration_error", "MODELWARDEN_BASE_URL must be an HTTP URL")
    if parsed.username is not None or parsed.password is not None:
        raise McpFailure("configuration_error", "MODELWARDEN_BASE_URL must not contain userinfo")
    if parsed.query or parsed.fragment:
        raise McpFailure("configuration_error", "MODELWARDEN_BASE_URL must not contain query data")
    # R8-42: refuse plaintext remote HTTP for MCP admin/client traffic.
    if parsed.scheme == "http" and not _is_loopback_host(hostname):
        raise McpFailure("configuration_error", "non-loopback MODELWARDEN_BASE_URL must use https://")
    return parsed


def load_settings() -> Settings:
    client = _credential(
        "client inference credential",
        "MODELWARDEN_CLIENT_API_KEY",
        "MODELWARDEN_CLIENT_API_KEY_FILE",
    )
    admin = _credential(
        "administrator bearer",
        "MODELWARDEN_ADMIN_BEARER",
        "MODELWARDEN_ADMIN_BEARER_FILE",
    )
    if client and admin and client == admin:
        raise McpFailure(
            "configuration_error",
            "client inference and administrator credentials must be distinct",
        )
    return Settings(
        base_url=_base_url(),
        client_api_key=client,
        admin_bearer=admin,
        connect_timeout=_timeout("MODELWARDEN_MCP_CONNECT_TIMEOUT_SECONDS", 3.0),
        request_timeout=_timeout("MODELWARDEN_MCP_REQUEST_TIMEOUT_SECONDS", 10.0),
    )


def _base_path(parsed: ParseResult) -> str:
    return parsed.path.rstrip("/")


def _endpoint(parsed: ParseResult, path: str, query: Mapping[str, Any] | None = None) -> str:
    target = f"{_base_path(parsed)}{path}"
    if query:
        target = f"{target}?{urlencode(query)}"
    return target


def _remaining(deadline: float) -> float:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise McpFailure("timeout", "ModelWarden did not respond within the MCP bound")
    return remaining


class _DeadlineReader(io.RawIOBase):
    """Apply the remaining budget to every underlying socket read.

    HTTPResponse can detach a Connection: close socket from HTTPConnection.
    Keeping the response's own reader under the deadline also covers status
    and header lines, which a peer can otherwise drip indefinitely.
    """

    def __init__(self, sock: socket.socket, deadline: float, timeout: float) -> None:
        self._socket = sock
        self._reader = sock.makefile("rb", buffering=0)
        self._deadline = deadline
        self._timeout = timeout

    def readable(self) -> bool:
        return True

    def readinto(self, buffer: Any) -> int | None:
        self._socket.settimeout(min(self._timeout, _remaining(self._deadline)))
        return self._reader.readinto(buffer)

    def close(self) -> None:
        try:
            self._reader.close()
        finally:
            super().close()


class _DeadlineResponseSocket:
    def __init__(self, sock: socket.socket, deadline: float, timeout: float) -> None:
        self._socket = sock
        self._deadline = deadline
        self._timeout = timeout

    def makefile(self, mode: str) -> io.BufferedReader:
        if mode != "rb":
            raise ValueError("HTTP response reader must be binary")
        return io.BufferedReader(_DeadlineReader(self._socket, self._deadline, self._timeout))


def _set_socket_deadline(
    connection: http.client.HTTPConnection | http.client.HTTPSConnection,
    deadline: float,
    preferred: float,
) -> None:
    remaining = _remaining(deadline)
    if connection.sock is not None:
        connection.sock.settimeout(min(preferred, remaining))


def _read_bounded(
    response: http.client.HTTPResponse,
    connection: http.client.HTTPConnection | http.client.HTTPSConnection,
    deadline: float,
    preferred_timeout: float,
) -> bytes:
    content_length = response.getheader("Content-Length")
    if content_length:
        try:
            length = int(content_length)
            if length < 0:
                raise McpFailure("schema_error", "ModelWarden response has an invalid length")
            if length > MAX_RESPONSE_BYTES:
                raise McpFailure("response_too_large", "ModelWarden response exceeds the MCP bound")
        except ValueError as error:
            raise McpFailure("schema_error", "ModelWarden response has an invalid length") from error
    chunks: list[bytes] = []
    total = 0
    while True:
        _remaining(deadline)
        _set_socket_deadline(connection, deadline, preferred_timeout)
        chunk_size = min(32 * 1024, MAX_RESPONSE_BYTES - total + 1)
        # read1 returns whatever is currently available instead of waiting
        # for a full chunk. Combined with the monotonic deadline this prevents
        # a peer that drips bytes forever from resetting the timeout per read.
        reader = getattr(response, "read1", None)
        chunk = reader(chunk_size) if callable(reader) else response.read(chunk_size)
        if not chunk:
            break
        chunks.append(chunk)
        total += len(chunk)
        if total > MAX_RESPONSE_BYTES:
            raise McpFailure("response_too_large", "ModelWarden response exceeds the MCP bound")
    return b"".join(chunks)


def _safe_server_detail(value: Any, key: str) -> Any:
    """Keep only bounded, non-secret fields from a structured API error."""
    if key in {"status", "current_revision", "current_provider_revision", "action_id", "operation", "enforcement_reason", "entitlement", "persistence", "runtime", "changed", "retryable", "expires_at", "harness"}:
        if isinstance(value, (str, int, float, bool)) or value is None:
            if isinstance(value, str) and len(value.encode("utf-8")) > MAX_MANAGEMENT_STRING_BYTES:
                return None
            return value
        if key == "entitlement" and isinstance(value, dict):
            result: dict[str, Any] = {}
            for child in ("feature", "state", "tier", "purchase_type", "enforcement_reason"):
                child_value = value.get(child)
                if isinstance(child_value, str) and len(child_value.encode("utf-8")) <= MAX_MANAGEMENT_STRING_BYTES:
                    result[child] = child_value
                elif child_value is None:
                    result[child] = None
            return result
    return None


def _failure_from_http(status: int, value: Any) -> McpFailure:
    body = value if isinstance(value, dict) else {}
    error = body.get("error") if isinstance(body.get("error"), dict) else body
    raw_code = error.get("code") if isinstance(error, dict) else None
    code = raw_code if isinstance(raw_code, str) else ""
    # Session-gated refusals (a Claude Code hold, a stopped session) and
    # password re-entry (an action the owner picked for step-up) name their
    # reason in a top-level "status" instead of error.code.
    if not code and body.get("status") in {"operator_session_required", "bearer_refused", "step_up_required"}:
        code = body["status"]
    status_codes = {
        401: "auth_required",
        403: "forbidden",
        404: "not_found",
        405: "method_not_allowed",
        409: "conflict",
        428: "revision_required",
        402: "license_required",
    }
    known = {
        "stale_revision": "stale_revision",
        "stale_confirmation": "stale_confirmation",
        "approval_expired": "stale_confirmation",
        "approval_not_found": "not_found",
        "approval_already_resolved": "stale_confirmation",
        "license_required": "license_required",
        "approval_tier_required": "license_required",
        "approval_entitlement_missing": "license_required",
        "approval_license_restricted": "license_required",
        "write_failed": "write_failed",
        "prepare_failed": "prepare_failed",
        "apply_failed": "apply_failed",
        "apply_unknown": "apply_unknown",
        "revision_required": "revision_required",
        "operator_session_required": "operator_session_required",
        "bearer_refused": "password_reentry_required",
        "step_up_required": "password_reentry_required",
        "mcp_harness_disabled": "mcp_harness_disabled",
        "update_required": "update_required",
    }
    # Refusal contract: a refusal code this version does not know passes
    # through, never dropped. Only a definite refusal (4xx) with a plain lower-case label
    # keeps its code; a 5xx stays generic, so an apply whose outcome is unknown is still
    # reported as apply_unknown, never as a refusal.
    if code in known:
        mapped = known[code]
    elif 400 <= status < 500 and re.fullmatch(r"[a-z][a-z0-9_]{0,63}", code):
        mapped = code
    else:
        mapped = status_codes.get(status, "http_error")
    details: dict[str, Any] = {"status": status}
    if isinstance(error, dict):
        for key, raw_value in error.items():
            if str(key) == "status":
                continue  # the HTTP status stays; a body "status" is a reason word
            safe_value = _safe_server_detail(raw_value, str(key))
            if safe_value is not None:
                details[str(key)] = safe_value
    messages = {
        "auth_required": "ModelWarden rejected the configured administrator authority",
        "forbidden": "ModelWarden denied this administrator operation",
        "mcp_harness_disabled": "In-harness admin MCP access is disabled for this harness. Enable it in the ModelWarden Dashboard under Plugins -> In-Harness Admin MCP Controls",
        "operator_session_required": "This needs a person signed in to the password-protected ModelWarden dashboard; an API token, including this tool, cannot do it. Ask the operator to do it on the dashboard",
        "password_reentry_required": "The owner requires the dashboard password for this action; an API token, including this tool, cannot do it. Ask the owner to do it on the dashboard",
        "license_required": "ModelWarden entitlement does not permit this operation",
        "update_required": "ModelWarden must be updated to keep running; install the current version",
        "revision_required": "ModelWarden requires a current configuration revision",
        "stale_revision": "ModelWarden configuration changed; refresh and preview again",
        "stale_confirmation": "ModelWarden confirmation is stale or expired; preview again",
        "not_found": "ModelWarden resource was not found",
        "method_not_allowed": "ModelWarden management API does not support this operation",
        "write_failed": "ModelWarden did not persist this operation",
        "prepare_failed": "ModelWarden could not prepare this operation",
        "apply_failed": "ModelWarden could not apply this operation",
        "apply_unknown": "ModelWarden operation outcome is unknown; query the action receipt",
        "conflict": "ModelWarden rejected the management operation",
        "http_error": "ModelWarden returned an HTTP error",
    }
    return McpFailure(mapped, messages.get(mapped, "ModelWarden rejected the management operation"), **details)


def _request(
    settings: Settings,
    method: str,
    path: str,
    *,
    deadline: float,
    admin: bool = False,
    client: bool = False,
    query: Mapping[str, Any] | None = None,
    body: Any = None,
    headers_extra: Mapping[str, str] | None = None,
) -> HttpJson:
    if admin and client:
        raise McpFailure("configuration_error", "administrator and inference authorities cannot be combined")
    parsed = settings.base_url
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    connection_timeout = min(settings.connect_timeout, _remaining(deadline))
    headers = {
        "Accept": "application/json",
        "Connection": "close",
        "User-Agent": "ModelWarden-Codex-MCP/0.1",
    }
    if admin:
        if parsed.scheme == "http" and not _is_loopback_host(parsed.hostname or ""):
            raise McpFailure("configuration_error", "refusing to send administrator credential over plaintext non-loopback HTTP")
        if not settings.admin_bearer:
            raise McpFailure("auth_required", "administrator authority is not configured")
        headers["Authorization"] = f"Bearer {_http_bearer('administrator bearer', settings.admin_bearer)}"
        headers[MCP_HARNESS_HEADER] = _harness_id()
    elif client and settings.client_api_key:
        if parsed.scheme == "http" and not _is_loopback_host(parsed.hostname or ""):
            raise McpFailure("configuration_error", "refusing to send client credential over plaintext non-loopback HTTP")
        headers["Authorization"] = f"Bearer {_http_bearer('client inference credential', settings.client_api_key)}"
    if headers_extra:
        for key, value in headers_extra.items():
            if not isinstance(key, str) or not isinstance(value, str):
                raise McpFailure("configuration_error", "management request headers are invalid")
            if key.casefold() == "authorization":
                raise McpFailure("configuration_error", "management request cannot override authorization")
            headers[key] = value
    encoded_body: bytes | None = None
    if body is not None:
        try:
            encoded_body = json.dumps(body, ensure_ascii=True, separators=(",", ":")).encode("utf-8")
        except (TypeError, ValueError) as error:
            raise McpFailure("schema_error", "management request is not JSON-safe") from error
        if len(encoded_body) > MAX_MANAGEMENT_RESPONSE_BYTES:
            raise McpFailure("response_too_large", "management request exceeds the MCP bound")
        headers["Content-Type"] = "application/json"

    connection: http.client.HTTPConnection | http.client.HTTPSConnection
    if parsed.scheme == "https":
        connection = http.client.HTTPSConnection(
            parsed.hostname,
            port,
            timeout=connection_timeout,
            context=ssl.create_default_context(),
        )
    else:
        connection = http.client.HTTPConnection(parsed.hostname, port, timeout=connection_timeout)

    def response_factory(sock: socket.socket, *args: Any, **kwargs: Any) -> http.client.HTTPResponse:
        return http.client.HTTPResponse(
            _DeadlineResponseSocket(sock, deadline, settings.request_timeout), *args, **kwargs
        )

    connection.response_class = response_factory
    try:
        connection.request(method, _endpoint(parsed, path, query), body=encoded_body, headers=headers)
        _set_socket_deadline(connection, deadline, settings.request_timeout)
        response = connection.getresponse()
        _set_socket_deadline(connection, deadline, settings.request_timeout)
        if 300 <= response.status < 400:
            raise McpFailure("redirect_rejected", "ModelWarden returned a redirect")
        body_bytes = _read_bounded(response, connection, deadline, settings.request_timeout)
        try:
            value = json.loads(body_bytes.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as error:
            raise McpFailure("schema_error", "ModelWarden returned malformed JSON") from error
        if response.status in {401, 402, 403, 404, 405, 409, 428} or response.status < 200 or response.status >= 300:
            raise _failure_from_http(response.status, value)
        return HttpJson(response.status, path, value)
    except McpFailure:
        raise
    except (TimeoutError, socket.timeout) as error:
        raise McpFailure("timeout", "ModelWarden did not respond within the MCP bound") from error
    except (UnicodeEncodeError, ValueError) as error:
        raise McpFailure("configuration_error", "configured authority is invalid for an HTTP request") from error
    except (ConnectionError, OSError, http.client.HTTPException) as error:
        raise McpFailure("unavailable", "ModelWarden endpoint is unavailable") from error
    finally:
        connection.close()


def _get(
    settings: Settings,
    path: str,
    *,
    deadline: float,
    admin: bool = False,
    client: bool = False,
    query: Mapping[str, Any] | None = None,
) -> HttpJson:
    return _request(
        settings,
        "GET",
        path,
        deadline=deadline,
        admin=admin,
        client=client,
        query=query,
    )


def _require_dict(value: Any, name: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise McpFailure("schema_error", f"ModelWarden returned an invalid {name} object")
    return value


def _require_string(value: Mapping[str, Any], key: str, name: str) -> str:
    result = value.get(key)
    if not isinstance(result, str):
        raise McpFailure("schema_error", f"ModelWarden returned an invalid {name} field")
    return result


def _require_int(value: Mapping[str, Any], key: str, name: str) -> int:
    result = value.get(key)
    if isinstance(result, bool) or not isinstance(result, int):
        raise McpFailure("schema_error", f"ModelWarden returned an invalid {name} field")
    return result


def _expect(name: str, value: Any) -> None:
    if name == "health":
        _require_string(_require_dict(value, name), "status", name)
        return
    if name == "models":
        body = _require_dict(value, name)
        data = body.get("data")
        codex_models = body.get("models")
        if not isinstance(data, list) or not isinstance(codex_models, list):
            raise McpFailure("schema_error", "ModelWarden returned an invalid models response")
        if "object" in body and not isinstance(body["object"], str):
            raise McpFailure("schema_error", "ModelWarden returned an invalid models object field")
        for item in data:
            model = _require_dict(item, "model")
            _require_string(model, "id", "model id")
            if "object" in model and not isinstance(model["object"], str):
                raise McpFailure("schema_error", "ModelWarden returned an invalid model object field")
        for item in codex_models:
            model = _require_dict(item, "Codex model")
            _require_string(model, "slug", "Codex model slug")
        return
    if name == "providers":
        body = _require_dict(value, name)
        routes = body.get("routes")
        unassigned = body.get("unassigned", [])
        if not isinstance(routes, list) or not isinstance(unassigned, list):
            raise McpFailure("schema_error", "ModelWarden returned an invalid providers response")
        for route in routes:
            route_value = _require_dict(route, "provider route")
            _require_string(route_value, "model", "provider route model")
            providers = route_value.get("providers")
            if not isinstance(providers, list):
                raise McpFailure("schema_error", "ModelWarden returned an invalid provider list")
            for provider in providers:
                provider_value = _require_dict(provider, "provider")
                _require_string(provider_value, "name", "provider name")
                _require_string(provider_value, "status", "provider status")
                auth = _require_dict(provider_value.get("auth"), "provider auth")
                _require_string(auth, "status", "provider auth status")
        for provider in unassigned:
            provider_value = _require_dict(provider, "provider")
            _require_string(provider_value, "name", "provider name")
            _require_string(provider_value, "status", "provider status")
            auth = _require_dict(provider_value.get("auth"), "provider auth")
            _require_string(auth, "status", "provider auth status")
        return
    if name == "provider_health":
        if not isinstance(value, list):
            raise McpFailure("schema_error", "ModelWarden returned an invalid provider health response")
        for entry in value:
            health = _require_dict(entry, "provider health")
            for key in ("name", "provider_revision", "model", "status"):
                _require_string(health, key, "provider health")
            if not isinstance(health.get("identity"), dict):
                raise McpFailure("schema_error", "ModelWarden returned an invalid provider health identity")
            identity = health["identity"]
            kind = _require_string(identity, "kind", "provider health identity")
            if kind == "catalog":
                _require_string(identity, "provider_ref", "provider health identity")
            elif kind == "inline":
                _require_string(identity, "route_name", "provider health identity")
                _require_int(identity, "index", "provider health identity index")
            else:
                raise McpFailure("schema_error", "ModelWarden returned an unknown provider health identity")
            if "format" in health and not isinstance(health["format"], str):
                raise McpFailure("schema_error", "ModelWarden returned an invalid provider health format")
            if "auth_style" in health and not isinstance(health["auth_style"], str):
                raise McpFailure("schema_error", "ModelWarden returned an invalid provider health auth style")
            _require_int(health, "latency_ms", "provider health latency")
            _require_int(health, "generation", "provider health generation")
            if not isinstance(health.get("stale"), bool):
                raise McpFailure("schema_error", "ModelWarden returned an invalid provider health stale flag")
            for key in ("checked_at",):
                if key in health and health[key] is not None and (isinstance(health[key], bool) or not isinstance(health[key], int)):
                    raise McpFailure("schema_error", "ModelWarden returned an invalid provider health timestamp")
            if "auth_status" in health and health["auth_status"] is not None and not isinstance(health["auth_status"], str):
                raise McpFailure("schema_error", "ModelWarden returned an invalid provider health auth status")
        return
    if name == "entitlements":
        body = _require_dict(value, name)
        _require_string(body, "tier", name)
        _require_string(body, "purchase_type", name)
        return
    if name == "audit":
        body = _require_dict(value, name)
        events = body.get("events")
        if not isinstance(events, list):
            raise McpFailure("schema_error", "ModelWarden returned an invalid audit response")
        _require_int(body, "count", name)
        _require_int(body, "limit", name)
        for event in events:
            record = _require_dict(event, "audit event")
            for key in ("timestamp", "event_id", "session_id", "tool_name", "final_action", "risk_level"):
                _require_string(record, key, "audit event")
            _require_int(record, "latency_ms", "audit event latency")
        return
    if name == "errors":
        body = _require_dict(value, name)
        groups = body.get("groups")
        if not isinstance(groups, list):
            raise McpFailure("schema_error", "ModelWarden returned an invalid errors response")
        _require_int(body, "total", name)
        for group in groups:
            record = _require_dict(group, "error group")
            for key in ("id", "category", "severity"):
                _require_string(record, key, "error group")
            _require_int(record, "count", "error group count")
        return
    raise McpFailure("schema_error", "ModelWarden returned an unknown response shape")


def _project_model_item(item: Mapping[str, Any]) -> dict[str, Any]:
    allowed = ("id", "object", "created", "owned_by", "name", "context", "input", "output", "reasoning")
    result = {key: item[key] for key in allowed if key in item}
    for key in ("id", "object", "owned_by", "name"):
        if key in result and not isinstance(result[key], str):
            raise McpFailure("schema_error", "ModelWarden returned an invalid model metadata field")
    for key in ("created", "context", "input", "output"):
        if key in result and (isinstance(result[key], bool) or not isinstance(result[key], int)):
            raise McpFailure("schema_error", "ModelWarden returned an invalid model limit field")
    if "reasoning" in result and not isinstance(result["reasoning"], bool):
        raise McpFailure("schema_error", "ModelWarden returned an invalid model reasoning field")
    return result


def _project_codex_model(item: Mapping[str, Any]) -> dict[str, Any]:
    allowed = (
        "slug", "display_name", "default_reasoning_level", "supported_reasoning_levels",
        "supports_reasoning_summaries", "supports_reasoning_summary_parameter",
        "default_reasoning_summary", "support_verbosity", "default_verbosity",
        "supports_parallel_tool_calls", "supports_image_detail_original",
        "context_window", "max_context_window", "supports_search_tool",
        "input_modalities", "multi_agent_version",
    )
    result = {key: item[key] for key in allowed if key in item}
    for key in ("slug", "display_name", "default_reasoning_level", "default_reasoning_summary", "default_verbosity", "multi_agent_version"):
        if key in result and result[key] is not None and not isinstance(result[key], str):
            raise McpFailure("schema_error", "ModelWarden returned an invalid Codex model field")
    for key in (
        "supports_reasoning_summaries", "supports_reasoning_summary_parameter", "support_verbosity",
        "supports_parallel_tool_calls", "supports_image_detail_original", "supports_search_tool",
    ):
        if key in result and not isinstance(result[key], bool):
            raise McpFailure("schema_error", "ModelWarden returned an invalid Codex capability field")
    for key in ("context_window", "max_context_window"):
        if (
            key in result
            and result[key] is not None
            and (isinstance(result[key], bool) or not isinstance(result[key], int))
        ):
            raise McpFailure("schema_error", "ModelWarden returned an invalid Codex context field")
    if "supported_reasoning_levels" in result:
        levels = result["supported_reasoning_levels"]
        if not isinstance(levels, list):
            raise McpFailure("schema_error", "ModelWarden returned invalid reasoning levels")
        result["supported_reasoning_levels"] = [
            _project_reasoning_level(_require_dict(level, "reasoning level"))
            for level in levels
        ]
    if "input_modalities" in result:
        if not isinstance(result["input_modalities"], list) or not all(isinstance(value, str) for value in result["input_modalities"]):
            raise McpFailure("schema_error", "ModelWarden returned invalid input modalities")
    return result


def _project_reasoning_level(level: Mapping[str, Any]) -> dict[str, str]:
    effort = _require_string(level, "effort", "reasoning level")
    description = _require_string(level, "description", "reasoning level")
    return {"effort": effort, "description": description}


def _project_provider(provider: Mapping[str, Any]) -> dict[str, Any]:
    result = {key: provider[key] for key in ("name", "format", "priority", "status", "chatgpt_subscription_mode") if key in provider}
    if "format" in result and not isinstance(result["format"], str):
        raise McpFailure("schema_error", "ModelWarden returned an invalid provider format")
    if "priority" in result and (isinstance(result["priority"], bool) or not isinstance(result["priority"], int)):
        raise McpFailure("schema_error", "ModelWarden returned an invalid provider priority")
    if "chatgpt_subscription_mode" in result and not isinstance(result["chatgpt_subscription_mode"], bool):
        raise McpFailure("schema_error", "ModelWarden returned an invalid provider subscription flag")
    auth = _require_dict(provider.get("auth"), "provider auth")
    safe_auth = {key: auth[key] for key in ("type", "status", "expires_at", "refreshed_at", "account_is_fedramp", "can_refresh", "is_chatgpt_subscription") if key in auth}
    for key in ("type", "status"):
        if key in safe_auth and not isinstance(safe_auth[key], str):
            raise McpFailure("schema_error", "ModelWarden returned an invalid provider auth field")
    for key in ("expires_at", "refreshed_at"):
        if key in safe_auth and safe_auth[key] is not None and (isinstance(safe_auth[key], bool) or not isinstance(safe_auth[key], int)):
            raise McpFailure("schema_error", "ModelWarden returned an invalid provider auth timestamp")
    for key in ("account_is_fedramp", "can_refresh", "is_chatgpt_subscription"):
        if key in safe_auth and not isinstance(safe_auth[key], bool):
            raise McpFailure("schema_error", "ModelWarden returned an invalid provider auth flag")
    result["auth"] = safe_auth
    return result


def _project_providers(value: Mapping[str, Any]) -> dict[str, Any]:
    routes = []
    for route in value["routes"]:
        route_value = _require_dict(route, "provider route")
        routes.append({
            "model": route_value["model"],
            "providers": [_project_provider(_require_dict(item, "provider")) for item in route_value["providers"]],
        })
    unassigned = [_project_provider(_require_dict(item, "provider")) for item in value.get("unassigned", [])]
    cache = _require_dict(value.get("cache", {}), "provider cache")
    safe_cache = {key: cache[key] for key in ("provider_ttl_sec", "route_ttl_sec") if key in cache}
    for key in safe_cache:
        if isinstance(safe_cache[key], bool) or not isinstance(safe_cache[key], int):
            raise McpFailure("schema_error", "ModelWarden returned an invalid provider cache metric")
    return {"routes": routes, "unassigned": unassigned, "cache": safe_cache}


def _project_provider_health(value: list[Any]) -> list[dict[str, Any]]:
    result = []
    for item in value:
        health = _require_dict(item, "provider health")
        identity = _require_dict(health.get("identity"), "provider health identity")
        kind = _require_string(identity, "kind", "provider health identity")
        if kind == "catalog":
            safe_identity = {
                "kind": kind,
                "provider_ref": _require_string(identity, "provider_ref", "provider health identity"),
            }
        elif kind == "inline":
            safe_identity = {
                "kind": kind,
                "route_name": _require_string(identity, "route_name", "provider health identity"),
                "index": _require_int(identity, "index", "provider health identity index"),
            }
        else:
            raise McpFailure("schema_error", "ModelWarden returned an unknown provider health identity")
        safe = {key: health[key] for key in ("provider_revision", "name", "format", "auth_style", "model", "status", "latency_ms", "checked_at", "stale", "auth_status", "generation") if key in health}
        safe["identity"] = safe_identity
        result.append(safe)
    return result


ENTITLEMENT_STRING_KEYS = {"tier", "purchase_type", "usage_scope", "grace_state", "time_guard_label", "time_guard_state", "enforcement_reason", "judge_capacity_status"}
ENTITLEMENT_INT_KEYS = {"token_generation", "max_version_major", "max_concurrent_ops", "licensed_max_concurrent_ops", "effective_max_concurrent_ops", "active_judge_ops", "provider_count", "effective_provider_count", "licensed_provider_count", "issued_at", "expires_at", "entitlement_started_at", "business_evaluation_ends_at", "last_heartbeat_at", "last_trusted_time", "last_updated_at"}
ENTITLEMENT_BOOL_KEYS = {"custom_prompts", "non_loopback_bind", "advanced_dashboard", "policy_profiles", "self_consistency", "tool_allowlist", "tool_denylist", "safe_commands", "trusted_dirs", "audit_persist", "log_drains", "provider_routing", "managed_judge", "smart_judge", "standing_grants", "offline", "remote_wrapper", "remote_wrapper_fleet", "scm_integrations", "issue_tracking_integrations", "observability_basic", "observability_advanced", "observability_tracing", "anomaly_alerts_local", "anomaly_detection", "release_health", "uptime_monitoring", "uptime_fleet", "cron_monitoring", "profiling", "advanced_alert_channels", "stage_exclusions", "path_overrides", "graduated_enforcement", "danger_tiers", "dlp_basic", "dlp_egress", "approval_flow", "mcp_gateway", "licensed_dlp_basic", "licensed_dlp_egress", "licensed_approval_flow", "licensed_mcp_gateway"}
ENTITLEMENT_LIST_KEYS = {"active_features", "licensed_features"}


def _project_entitlements(value: Mapping[str, Any]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key in ENTITLEMENT_STRING_KEYS:
        if key in value:
            if key == "enforcement_reason" and value[key] is None:
                result[key] = None
                continue
            if not isinstance(value[key], str):
                raise McpFailure("schema_error", "ModelWarden returned an invalid entitlement status")
            result[key] = value[key]
    for key in ENTITLEMENT_INT_KEYS:
        if key in value:
            if isinstance(value[key], bool) or not isinstance(value[key], int):
                raise McpFailure("schema_error", "ModelWarden returned an invalid entitlement metric")
            result[key] = value[key]
    for key in ENTITLEMENT_BOOL_KEYS:
        if key in value:
            if not isinstance(value[key], bool):
                raise McpFailure("schema_error", "ModelWarden returned an invalid entitlement feature")
            result[key] = value[key]
    for key in ENTITLEMENT_LIST_KEYS:
        if key in value:
            if not isinstance(value[key], list) or not all(isinstance(item, str) for item in value[key]):
                raise McpFailure("schema_error", "ModelWarden returned an invalid entitlement feature list")
            result[key] = value[key]
    return result


AUDIT_SAFE_KEYS = (
    "allocation_id", "allocation_observation_status",
    "timestamp", "event_id", "session_id", "trace_id", "call_id",
    "provider", "model", "tool_name", "args_hash",
    "heuristic_result", "judge_result", "chain_result", "final_action", "risk_level", "latency_ms", "wire_format",
    "upstream_provider_name", "upstream_model", "route_model", "judge_provider_name", "judge_model",
    "judge_attempt_count", "self_consistency_attempt_count", "judge_latency_ms", "judge_timeout_ms",
    "judge_provider_count", "decision_source", "judge_verdict_source",
    "cache_creation_input_tokens", "cache_read_input_tokens", "dlp_verdict", "dlp_categories", "dlp_action",
    "dlp_redacted_span_count", "approval_state", "approval_ref_event_id",
)
AUDIT_STRING_KEYS = {
    "allocation_id", "allocation_observation_status", "timestamp", "event_id", "session_id", "trace_id",
    "call_id",
    "provider", "model", "tool_name", "heuristic_result", "judge_result", "chain_result", "final_action",
    "risk_level", "wire_format", "upstream_provider_name", "upstream_model", "route_model",
    "judge_provider_name", "judge_model", "decision_source", "judge_verdict_source", "dlp_verdict", "dlp_action",
    "approval_state", "approval_ref_event_id",
}
AUDIT_INT_KEYS = {
    "args_hash", "latency_ms", "judge_attempt_count", "self_consistency_attempt_count", "judge_latency_ms",
    "judge_timeout_ms", "judge_provider_count", "cache_creation_input_tokens", "cache_read_input_tokens",
    "dlp_redacted_span_count",
}
# The fixed words a partial audit page may carry. An unknown value is refused
# rather than passed through, so the agent never reads a reason it cannot act on.
AUDIT_INCOMPLETE_REASONS = frozenset({"history_window_truncated"})


def _is_mode_oracle_audit_row(record: Mapping[str, Any]) -> bool:
    if record.get("provider") == "hook:session-mode":
        return True
    final_action = record.get("final_action")
    if isinstance(final_action, str) and (
        final_action.startswith("session_mode_")
        or final_action.startswith("session_judge_instructions")
    ):
        return True
    return False


def _project_audit(value: Mapping[str, Any]) -> dict[str, Any]:
    events = []
    filtered_any = False
    for event in value["events"]:
        record = _require_dict(event, "audit event")
        for key in AUDIT_STRING_KEYS:
            if key in record and not isinstance(record[key], str):
                raise McpFailure("schema_error", "ModelWarden returned an invalid audit status field")
        for key in AUDIT_INT_KEYS:
            if key in record and (isinstance(record[key], bool) or not isinstance(record[key], int)):
                raise McpFailure("schema_error", "ModelWarden returned an invalid audit metric")
        if "dlp_categories" in record and (not isinstance(record["dlp_categories"], list) or not all(isinstance(item, str) for item in record["dlp_categories"])):
            raise McpFailure("schema_error", "ModelWarden returned invalid audit DLP categories")
        if _is_mode_oracle_audit_row(record):
            filtered_any = True
            continue
        item = {key: record[key] for key in AUDIT_SAFE_KEYS if key in record}
        if isinstance(item.get("final_action"), str) and item["final_action"].endswith(" (audit_only)"):
            item["final_action"] = item["final_action"][: -len(" (audit_only)")]
        events.append(item)
    projected = {
        "events": events,
        "count": len(events) if filtered_any else value["count"],
        "limit": value["limit"],
    }
    # A partial page must reach the agent as partial: `complete: false` means rows
    # before a truncated day window may be missing. Older proxies omit both keys,
    # and an absent key stays absent.
    if "complete" in value:
        if not isinstance(value["complete"], bool):
            raise McpFailure("schema_error", "ModelWarden returned an invalid audit completeness flag")
        projected["complete"] = value["complete"]
    if "incomplete_reason" in value:
        reason = value["incomplete_reason"]
        if not isinstance(reason, str) or reason not in AUDIT_INCOMPLETE_REASONS:
            raise McpFailure("schema_error", "ModelWarden returned an unknown audit incompleteness reason")
        projected["incomplete_reason"] = reason
    return projected


def _project_errors(value: Mapping[str, Any]) -> dict[str, Any]:
    groups = []
    for group in value["groups"]:
        record = _require_dict(group, "error group")
        for key in ("first_seen_ms", "last_seen_ms", "timestamp_ms"):
            if key in record and (isinstance(record[key], bool) or not isinstance(record[key], int)):
                raise McpFailure("schema_error", "ModelWarden returned an invalid error timestamp")
        if "fingerprint" in record and record["fingerprint"] is not None and not isinstance(record["fingerprint"], str):
            raise McpFailure("schema_error", "ModelWarden returned an invalid error fingerprint")
        groups.append({key: record[key] for key in ("id", "category", "severity", "count", "first_seen_ms", "last_seen_ms", "timestamp_ms", "fingerprint") if key in record})
    result = {"groups": groups, "total": value["total"]}
    for key in ("offset", "start", "limit", "severity"):
        if key in value:
            if key == "severity" and not isinstance(value[key], str):
                raise McpFailure("schema_error", "ModelWarden returned an invalid error severity filter")
            if key != "severity" and (isinstance(value[key], bool) or not isinstance(value[key], int)):
                raise McpFailure("schema_error", "ModelWarden returned an invalid error pagination field")
            result[key] = value[key]
    if isinstance(value.get("persistence"), dict):
        persistence = value["persistence"]
        expected_types = {
            "enabled": bool, "failed": bool, "dropped_records": int,
            "capacity": int, "history_included": bool, "retention_days": int,
        }
        for key, expected in expected_types.items():
            if key in persistence and (isinstance(persistence[key], bool) and expected is int or not isinstance(persistence[key], expected)):
                raise McpFailure("schema_error", "ModelWarden returned an invalid error persistence field")
        result["persistence"] = {key: persistence[key] for key in ("enabled", "failed", "dropped_records", "capacity", "history_included", "retention_days") if key in persistence}
    return result


def _project(name: str, value: Any) -> Any:
    _expect(name, value)
    if name == "health":
        return {"status": value["status"]}
    if name == "models":
        return {
            "object": value.get("object", "list"),
            "data": [_project_model_item(item) for item in value["data"]],
            "models": [_project_codex_model(item) for item in value["models"]],
        }
    if name == "providers":
        return _project_providers(value)
    if name == "provider_health":
        return _project_provider_health(value)
    if name == "entitlements":
        return _project_entitlements(value)
    if name == "audit":
        return _project_audit(value)
    if name == "errors":
        return _project_errors(value)
    raise McpFailure("schema_error", "ModelWarden returned an unknown response shape")


def _key_is_sensitive(key: str) -> bool:
    lowered = key.casefold().replace("-", "_")
    if lowered in SAFE_TOKEN_METRIC_KEYS:
        return False
    return lowered in SENSITIVE_EXACT_KEYS or lowered.endswith(SENSITIVE_KEY_SUFFIXES)


def _sanitize_string(value: str, secret_values: tuple[str, ...]) -> str:
    for secret in secret_values:
        if secret:
            value = value.replace(secret, "[REDACTED]")
    # Consume the complete bearer value first; otherwise the generic
    # authorization matcher would redact only the word "Bearer" and leave
    # the credential token visible.
    value = BEARER_TEXT.sub(r"\1[REDACTED]", value)
    value = SENSITIVE_TEXT.sub(r"\1[REDACTED]", value)
    if "://" in value:
        try:
            parsed = urlsplit(value)
            if parsed.scheme in {"http", "https"} and parsed.netloc:
                host = parsed.hostname or ""
                if ":" in host and not host.startswith("["):
                    host = f"[{host}]"
                port = parsed.port
                netloc = host if port is None else f"{host}:{port}"
                value = urlunsplit((parsed.scheme, netloc, parsed.path, "", ""))
        except ValueError:
            pass
    encoded = value.encode("utf-8", errors="replace")
    if len(encoded) > MAX_STRING_BYTES:
        value = encoded[:MAX_STRING_BYTES].decode("utf-8", errors="ignore") + "...[TRUNCATED]"
    return value


def _redact(value: Any, key: str = "", secret_values: tuple[str, ...] = ()) -> Any:
    if key and _key_is_sensitive(key):
        return "[REDACTED]"
    if isinstance(value, dict):
        return {str(child_key): _redact(child_value, str(child_key), secret_values) for child_key, child_value in value.items()}
    if isinstance(value, list):
        return [_redact(item, key, secret_values) for item in value]
    if isinstance(value, str):
        return _sanitize_string(value, secret_values)
    return value


def _safe_result(value: Any, settings: Settings) -> dict[str, Any]:
    sanitized = _redact(value, secret_values=tuple(secret for secret in (settings.client_api_key, settings.admin_bearer) if secret))
    try:
        encoded = json.dumps(sanitized, ensure_ascii=True, separators=(",", ":"))
    except (TypeError, ValueError) as error:
        raise McpFailure("schema_error", "ModelWarden response is not JSON-safe") from error
    if len(encoded.encode("utf-8")) > MAX_RESULT_BYTES:
        raise McpFailure("response_too_large", "ModelWarden response exceeds the MCP result bound")
    return sanitized


def _limit(arguments: Mapping[str, Any]) -> int:
    unknown = set(arguments) - {"limit"}
    if unknown:
        raise McpFailure("invalid_arguments", "tool arguments are not supported")
    value = arguments.get("limit", DEFAULT_LIMIT)
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= MAX_LIMIT:
        raise McpFailure("invalid_arguments", f"limit must be an integer from 1 to {MAX_LIMIT}")
    return value


def _bounded_management_string(value: Any, name: str, *, pattern: re.Pattern[str] | None = None) -> str:
    if not isinstance(value, str) or not value:
        raise McpFailure("invalid_arguments", f"{name} must be a bounded non-empty string")
    try:
        encoded = value.encode("utf-8")
    except UnicodeEncodeError as error:
        raise McpFailure("invalid_arguments", f"{name} must be valid UTF-8") from error
    if len(encoded) > MAX_MANAGEMENT_STRING_BYTES:
        raise McpFailure("invalid_arguments", f"{name} must be a bounded non-empty string")
    if any(ord(char) < 32 for char in value):
        raise McpFailure("invalid_arguments", f"{name} contains control characters")
    if pattern is not None and not pattern.fullmatch(value):
        raise McpFailure("invalid_arguments", f"{name} has an invalid format")
    return value


def _management_revision(value: Any, name: str = "expected_revision") -> str:
    result = _bounded_management_string(value, name, pattern=REVISION_PATTERN)
    return result


def _management_digest(value: Any) -> str:
    return _bounded_management_string(value, "payload_digest", pattern=REVISION_PATTERN)


def _management_arguments(arguments: Mapping[str, Any], *, required: set[str], allowed: set[str]) -> None:
    unknown = set(arguments) - allowed
    if unknown or not required.issubset(arguments):
        raise McpFailure("invalid_arguments", "tool arguments do not match the management schema")


def _confirmation_arguments(arguments: Mapping[str, Any]) -> tuple[bool, str | None, str | None]:
    confirm = arguments.get("confirm", False)
    if not isinstance(confirm, bool):
        raise McpFailure("invalid_arguments", "confirm must be a boolean")
    confirmation_id = arguments.get("confirmation_id")
    payload_digest = arguments.get("payload_digest")
    if confirm:
        confirmation = _bounded_management_string(confirmation_id, "confirmation_id", pattern=OPAQUE_REF_PATTERN)
        digest = _management_digest(payload_digest)
        return True, confirmation, digest
    if confirmation_id is not None or payload_digest is not None:
        raise McpFailure("invalid_arguments", "confirmation_id and payload_digest require confirm=true")
    return False, None, None


def _management_object(value: Any, name: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise McpFailure("schema_error", f"ModelWarden returned an invalid {name} object")
    return value


def _management_closed_object(value: Any, name: str, keys: set[str]) -> dict[str, Any]:
    body = _management_object(value, name)
    if set(body) != keys:
        raise McpFailure("schema_error", f"ModelWarden returned an invalid {name} shape")
    return body


def _management_string_field(value: Mapping[str, Any], key: str, name: str, *, optional: bool = False) -> str | None:
    if key not in value and optional:
        return None
    return _bounded_management_string(value.get(key), name)


def _management_revision_field(value: Mapping[str, Any], key: str = "revision") -> str:
    return _management_revision(value.get(key), key)


def _management_int_field(value: Mapping[str, Any], key: str, name: str, *, optional: bool = False) -> int | None:
    if key not in value and optional:
        return None
    raw = value.get(key)
    if isinstance(raw, bool) or not isinstance(raw, int) or raw < 0:
        raise McpFailure("schema_error", f"ModelWarden returned an invalid {name} field")
    return raw


def _project_management_entitlements(value: Any) -> dict[str, Any]:
    body = _management_closed_object(
        value,
        "entitlements",
        {"tier", "purchase_type", "active_features", "licensed_features", "grace_state", "time_guard_state", "enforcement_reason"},
    )
    result: dict[str, Any] = {}
    for key in ("tier", "purchase_type", "grace_state", "time_guard_state", "enforcement_reason"):
        raw = body.get(key)
        if key == "purchase_type" and raw == "":
            # Free has no purchase: the proxy reports an empty purchase type.
            raw = None
        if raw is not None and not isinstance(raw, str):
            raise McpFailure("schema_error", "ModelWarden returned an invalid entitlement field")
        if isinstance(raw, str):
            _bounded_management_string(raw, f"entitlements.{key}")
        result[key] = raw
    for key in ("active_features", "licensed_features"):
        raw = body.get(key, [])
        if not isinstance(raw, list) or len(raw) > MAX_MANAGEMENT_ITEMS or not all(isinstance(item, str) for item in raw):
            raise McpFailure("schema_error", "ModelWarden returned invalid entitlement features")
        result[key] = [_bounded_management_string(item, f"entitlements.{key}") for item in raw]
    return result


def _project_management_preview_entitlement(value: Any) -> dict[str, str]:
    body = _management_closed_object(value, "preview entitlement", {"feature", "state"})
    feature = _bounded_management_string(body["feature"], "preview entitlement feature")
    state = _bounded_management_string(body["state"], "preview entitlement state")
    return {"feature": feature, "state": state}


def _project_management_snapshot(value: Any) -> dict[str, Any]:
    body = _management_object(value, "management snapshot")
    if set(body) != {"revision", "entitlements", "provider_refs", "routes", "aliases", "policy", "credentials", "health"}:
        raise McpFailure("schema_error", "ModelWarden returned an invalid management snapshot shape")
    revision = _management_revision_field(body)

    provider_refs_raw = body["provider_refs"]
    if not isinstance(provider_refs_raw, list) or len(provider_refs_raw) > MAX_PROVIDER_REFS:
        raise McpFailure("schema_error", "ModelWarden returned invalid provider references")
    provider_refs = [_provider_ref(item) for item in provider_refs_raw]
    if provider_refs != sorted(provider_refs, key=lambda item: item.encode("utf-8")) or len(set(provider_refs)) != len(provider_refs):
        raise McpFailure("schema_error", "ModelWarden provider references are not sorted and unique")

    routes_raw = body["routes"]
    if not isinstance(routes_raw, list) or len(routes_raw) > MAX_PROVIDER_REFS:
        raise McpFailure("schema_error", "ModelWarden returned invalid management routes")
    routes: list[dict[str, Any]] = []
    for route_raw in routes_raw:
        route = _management_closed_object(route_raw, "management route", {"name", "bindings"})
        route_name = _bounded_management_string(route["name"], "route name", pattern=ALIAS_PATTERN)
        bindings_raw = route["bindings"]
        if not isinstance(bindings_raw, list) or len(bindings_raw) > MAX_MANAGEMENT_ITEMS:
            raise McpFailure("schema_error", "ModelWarden returned invalid route bindings")
        bindings: list[dict[str, Any]] = []
        for binding_raw in bindings_raw:
            binding = _management_closed_object(binding_raw, "route binding", {"provider_ref", "priority", "status", "auth_status"})
            provider_ref = binding["provider_ref"]
            if provider_ref is not None:
                provider_ref = _provider_ref(provider_ref)
            priority = _management_int_field(binding, "priority", "binding priority")
            if priority is None or priority > MAX_U32:
                raise McpFailure("schema_error", "ModelWarden returned an invalid binding priority")
            selected = {
                "provider_ref": provider_ref,
                "priority": priority,
                "status": _bounded_management_string(binding["status"], "binding status"),
                "auth_status": _bounded_management_string(binding["auth_status"], "binding auth status"),
            }
            bindings.append(selected)
        routes.append({"name": route_name, "bindings": bindings})

    aliases_raw = body["aliases"]
    if not isinstance(aliases_raw, dict) or len(aliases_raw) > MAX_MANAGEMENT_ITEMS:
        raise McpFailure("schema_error", "ModelWarden returned invalid management aliases")
    aliases: dict[str, str] = {}
    for alias, target in aliases_raw.items():
        alias_name = _bounded_management_string(alias, "alias", pattern=ALIAS_PATTERN)
        aliases[alias_name] = _bounded_management_string(target, "alias target", pattern=ALIAS_PATTERN)

    policy_raw = _management_closed_object(body["policy"], "management policy", {"heuristics", "judge"})
    policy: dict[str, Any] = {}
    heuristics_raw = _management_closed_object(policy_raw["heuristics"], "heuristic policy", {"unjudged_flag_action", "pattern_tiers"})
    action = _bounded_management_string(heuristics_raw["unjudged_flag_action"], "unjudged_flag_action")
    if action not in {"allow", "deny", "ask"}:
        raise McpFailure("schema_error", "ModelWarden returned an invalid unjudged action")
    heuristics: dict[str, Any] = {"unjudged_flag_action": action}
    tiers_raw = heuristics_raw["pattern_tiers"]
    if not isinstance(tiers_raw, dict) or len(tiers_raw) > MAX_MANAGEMENT_PATTERN_TIERS:
        raise McpFailure("schema_error", "ModelWarden returned invalid heuristic tiers")
    tiers: dict[str, str] = {}
    for pattern_name, tier in tiers_raw.items():
        key = _bounded_management_string(pattern_name, "pattern name")
        value_tier = _bounded_management_string(tier, "pattern tier")
        if value_tier not in {"block", "judge", "off"}:
            raise McpFailure("schema_error", "ModelWarden returned an invalid pattern tier")
        tiers[key] = value_tier
    heuristics["pattern_tiers"] = tiers
    policy["heuristics"] = heuristics

    judge_keys = {
        "on_error", "timeout_ms", "max_retries", "retry_on_rate_limit", "review_policy", "smart_mode",
        "context_messages", "context_token_budget", "script_inspection_lines", "include_tool_args",
        "tool_part_truncation", "self_consistency", "self_consistency_retries", "confidence_rethreshold",
        "max_tokens", "log_prompts", "managed", "provider_chain",
    }
    judge_raw = _management_closed_object(policy_raw["judge"], "management Judge policy", judge_keys)
    judge: dict[str, Any] = {}
    for key in ("on_error", "review_policy"):
        value = _bounded_management_string(judge_raw[key], f"judge.{key}")
        if key == "on_error" and value not in {"allow", "deny"}:
            raise McpFailure("schema_error", "ModelWarden returned an invalid judge.on_error field")
        if key == "review_policy" and value not in {"flagged_only", "all_tools"}:
            raise McpFailure("schema_error", "ModelWarden returned an invalid judge.review_policy field")
        judge[key] = value
    for key in ("timeout_ms", "max_retries", "context_messages", "context_token_budget", "script_inspection_lines", "tool_part_truncation", "self_consistency_retries", "max_tokens"):
        value = _management_int_field(judge_raw, key, f"judge.{key}")
        maximum = MAX_U64 if key == "timeout_ms" else MAX_U32
        minimum = 1 if key == "max_tokens" else 0
        if value is None or not minimum <= value <= maximum:
            raise McpFailure("schema_error", f"ModelWarden returned an out-of-range judge.{key} field")
        judge[key] = value
    for key in ("retry_on_rate_limit", "smart_mode", "include_tool_args", "self_consistency", "log_prompts"):
        if not isinstance(judge_raw[key], bool):
            raise McpFailure("schema_error", f"ModelWarden returned an invalid judge.{key} field")
        judge[key] = judge_raw[key]
    threshold = judge_raw["confidence_rethreshold"]
    if isinstance(threshold, bool) or not isinstance(threshold, (int, float)) or not math.isfinite(threshold):
        raise McpFailure("schema_error", "ModelWarden returned an invalid confidence threshold")
    judge["confidence_rethreshold"] = threshold
    managed_raw = judge_raw["managed"]
    if managed_raw is not None:
        managed = _management_closed_object(managed_raw, "managed Judge policy", {"enabled", "model"})
        if not isinstance(managed["enabled"], bool):
            raise McpFailure("schema_error", "ModelWarden returned an invalid managed Judge enabled field")
        judge["managed"] = {"enabled": managed["enabled"], "model": _bounded_management_string(managed["model"], "managed Judge model")}
    else:
        judge["managed"] = None
    chain_raw = judge_raw["provider_chain"]
    if not isinstance(chain_raw, list) or len(chain_raw) > MAX_MANAGEMENT_ITEMS:
        raise McpFailure("schema_error", "ModelWarden returned invalid Judge chain")
    chain: list[dict[str, Any]] = []
    for item_raw in chain_raw:
        item = _management_closed_object(item_raw, "Judge chain entry", {"index", "kind", "provider_ref"})
        index = _management_int_field(item, "index", "Judge chain index")
        kind = _bounded_management_string(item.get("kind"), "Judge chain kind")
        provider_ref = item["provider_ref"]
        if provider_ref is not None:
            provider_ref = _bounded_management_string(provider_ref, "Judge chain provider_ref")
        selected = {"index": index, "kind": kind, "provider_ref": provider_ref}
        chain.append(selected)
    judge["provider_chain"] = chain
    policy["judge"] = judge

    credentials_raw = _management_closed_object(body["credentials"], "management credentials", {"revision", "provider_revision", "accounts"})
    credentials: dict[str, Any] = {
        "revision": _management_revision(credentials_raw.get("revision"), "credentials revision"),
        "provider_revision": _bounded_management_string(credentials_raw.get("provider_revision"), "provider credential revision"),
    }
    accounts_raw = credentials_raw["accounts"]
    if not isinstance(accounts_raw, list) or len(accounts_raw) > MAX_MANAGEMENT_ITEMS:
        raise McpFailure("schema_error", "ModelWarden returned invalid credential accounts")
    accounts: list[dict[str, Any]] = []
    for account_raw in accounts_raw:
        account = _management_closed_object(account_raw, "credential account", {"account_id", "mode", "can_reload", "key_slots"})
        selected_account: dict[str, Any] = {
            "account_id": _bounded_management_string(account["account_id"], "credential account id"),
            "mode": _bounded_management_string(account["mode"], "credential account mode"),
            "can_reload": account["can_reload"],
            "key_slots": _management_int_field(account, "key_slots", "credential key slots"),
        }
        if not isinstance(selected_account["can_reload"], bool):
            raise McpFailure("schema_error", "ModelWarden returned an invalid credential reload flag")
        accounts.append(selected_account)
    credentials["accounts"] = accounts

    health_raw = _management_closed_object(body["health"], "management health", {"generation", "entries"})
    generation = _management_int_field(health_raw, "generation", "health generation")
    if generation is None or generation > MAX_U64:
        raise McpFailure("schema_error", "ModelWarden returned an invalid health generation")
    entries_raw = health_raw["entries"]
    if not isinstance(entries_raw, list) or len(entries_raw) > MAX_PROVIDER_REFS:
        raise McpFailure("schema_error", "ModelWarden returned invalid management health entries")
    entries: list[dict[str, Any]] = []
    for entry_raw in entries_raw:
        entry = _management_closed_object(entry_raw, "management health entry", {"identity", "status", "latency_ms", "stale", "generation"})
        identity_raw = _management_object(entry["identity"], "management health identity")
        kind = identity_raw.get("kind")
        if kind == "catalog":
            identity = _management_closed_object(identity_raw, "catalog health identity", {"kind", "provider_ref"})
            projected_identity = {"kind": "catalog", "provider_ref": _bounded_management_string(identity["provider_ref"], "health provider_ref")}
        elif kind == "inline":
            identity = _management_closed_object(identity_raw, "inline health identity", {"kind", "route_name", "index"})
            index = _management_int_field(identity, "index", "health identity index")
            if index is None or index > MAX_U32:
                raise McpFailure("schema_error", "ModelWarden returned an invalid health identity index")
            projected_identity = {"kind": "inline", "route_name": _bounded_management_string(identity["route_name"], "health route_name"), "index": index}
        else:
            raise McpFailure("schema_error", "ModelWarden returned an invalid management health identity")
        entry_generation = _management_int_field(entry, "generation", "health entry generation")
        latency = _management_int_field(entry, "latency_ms", "health latency")
        if entry_generation is None or entry_generation > MAX_U64 or latency is None or latency > MAX_U64:
            raise McpFailure("schema_error", "ModelWarden returned invalid management health metrics")
        if not isinstance(entry["stale"], bool):
            raise McpFailure("schema_error", "ModelWarden returned an invalid health stale field")
        selected_entry = {
            "identity": projected_identity,
            "status": _bounded_management_string(entry["status"], "health status"),
            "latency_ms": latency,
            "stale": entry["stale"],
            "generation": entry_generation,
        }
        entries.append(selected_entry)

    return {
        "revision": revision,
        "entitlements": _project_management_entitlements(body.get("entitlements", {})),
        "provider_refs": provider_refs,
        "routes": routes,
        "aliases": aliases,
        "policy": policy,
        "credentials": credentials,
        "health": {"generation": generation, "entries": entries},
    }


def _management_snapshot(settings: Settings, *, deadline: float) -> dict[str, Any]:
    response = _request(settings, "GET", MANAGEMENT_SNAPSHOT_PATH, deadline=deadline, admin=True)
    try:
        return _project_management_snapshot(response.value)
    except McpFailure as failure:
        if failure.code == "invalid_arguments":
            raise McpFailure("schema_error", "ModelWarden returned an invalid management snapshot") from failure
        raise


def _project_credentials_status(value: Any) -> dict[str, Any]:
    body = _management_object(value, "credentials status")
    if body.get("ok") is False:
        raise _failure_from_http(400, body)
    if set(body) != {
        "revision", "mode", "legacy_admin_bearer", "proxy_key_in_config", "proxy_key_mode", "proxy_key_source",
        "provider_accounts", "inline_providers", "provider_revision", "wrapper_revision", "wrapper", "drain_revision",
        "log_drains", "mcp_servers", "notification_revision", "notification_channels", "migration_supported",
        "persistence_available", "credential_source", "backup_inventory",
    }:
        raise McpFailure("schema_error", "ModelWarden returned an invalid credential status shape")
    result: dict[str, Any] = {}
    revision = body.get("revision", body.get("config_revision"))
    result["revision"] = _management_revision(revision, "credentials revision")
    provider_revision = body.get("provider_revision")
    if provider_revision is not None:
        result["provider_revision"] = _bounded_management_string(provider_revision, "provider credential revision")
    accounts_raw = body.get("provider_accounts")
    if accounts_raw is None:
        raise McpFailure("schema_error", "ModelWarden returned no provider credential accounts")
    if not isinstance(accounts_raw, list) or len(accounts_raw) > MAX_MANAGEMENT_ITEMS:
        raise McpFailure("schema_error", "ModelWarden returned invalid credential accounts")
    accounts: list[dict[str, Any]] = []
    for account_raw in accounts_raw:
        account = _management_object(account_raw, "credential account")
        selected: dict[str, Any] = {}
        for key in ("account_id", "mode"):
            selected[key] = _bounded_management_string(account.get(key), f"credential {key}")
        for key in ("can_reload", "has_primary"):
            if key in account:
                if not isinstance(account[key], bool):
                    raise McpFailure("schema_error", f"ModelWarden returned an invalid credential {key}")
                selected[key] = account[key]
        for key in ("key_slots",):
            if key in account:
                selected[key] = _management_int_field(account, key, f"credential {key}")
        accounts.append(selected)
    result["accounts"] = accounts
    return result


def _preview_identifier(value: Any, name: str) -> str:
    return _bounded_management_string(value, name, pattern=ALIAS_PATTERN)


def _preview_route_bindings(value: Any, name: str) -> list[dict[str, Any]]:
    if not isinstance(value, list) or len(value) > MAX_MANAGEMENT_ITEMS:
        raise McpFailure("schema_error", f"ModelWarden returned invalid {name}")
    result: list[dict[str, Any]] = []
    for item_raw in value:
        item = _management_closed_object(item_raw, name, {"provider_ref", "priority", "status", "auth_status"})
        provider_ref = item["provider_ref"]
        if provider_ref is not None:
            provider_ref = _provider_ref(provider_ref)
        priority = _management_int_field(item, "priority", f"{name}.priority")
        if priority is None or priority > MAX_U32:
            raise McpFailure("schema_error", f"ModelWarden returned invalid {name}.priority")
        result.append({
            "provider_ref": provider_ref,
            "priority": priority,
            "status": _bounded_management_string(item["status"], f"{name}.status"),
            "auth_status": _bounded_management_string(item["auth_status"], f"{name}.auth_status"),
        })
    return result


def _preview_heuristics(value: Any, name: str) -> dict[str, Any]:
    body = _management_closed_object(value, name, {"unjudged_flag_action", "pattern_tiers"})
    action = _bounded_management_string(body["unjudged_flag_action"], f"{name}.unjudged_flag_action")
    if action not in {"allow", "deny", "ask"}:
        raise McpFailure("schema_error", f"ModelWarden returned invalid {name}.unjudged_flag_action")
    tiers_raw = body["pattern_tiers"]
    if not isinstance(tiers_raw, dict) or len(tiers_raw) > MAX_MANAGEMENT_PATTERN_TIERS:
        raise McpFailure("schema_error", f"ModelWarden returned invalid {name}.pattern_tiers")
    tiers: dict[str, str] = {}
    for key, tier in tiers_raw.items():
        safe_key = _bounded_management_string(key, f"{name}.pattern_tiers key")
        safe_tier = _bounded_management_string(tier, f"{name}.pattern_tiers value")
        if safe_tier not in {"block", "judge", "off"}:
            raise McpFailure("schema_error", f"ModelWarden returned invalid {name}.pattern_tiers value")
        tiers[safe_key] = safe_tier
    return {"unjudged_flag_action": action, "pattern_tiers": tiers}


def _preview_judge(value: Any, name: str) -> dict[str, Any]:
    # Reuse the exact snapshot Judge projection validator. It is closed and
    # carries every scalar field emitted by the Rust facade.
    body = _management_closed_object(value, name, {
        "on_error", "timeout_ms", "max_retries", "retry_on_rate_limit", "review_policy", "smart_mode",
        "context_messages", "context_token_budget", "script_inspection_lines", "include_tool_args",
        "tool_part_truncation", "self_consistency", "self_consistency_retries", "confidence_rethreshold",
        "max_tokens", "log_prompts", "managed", "provider_chain",
    })
    projected = _project_management_snapshot({
        "revision": "0" * 64,
        "entitlements": {"tier": "free", "purchase_type": "private", "active_features": [], "licensed_features": [], "grace_state": "active", "time_guard_state": "valid", "enforcement_reason": None},
        "provider_refs": [], "routes": [], "aliases": {}, "policy": {"heuristics": {"unjudged_flag_action": "allow", "pattern_tiers": {}}, "judge": body},
        "credentials": {"revision": "0" * 64, "provider_revision": "preview-provider", "accounts": []},
        "health": {"generation": 0, "entries": []},
    })
    return projected["policy"]["judge"]


def _preview_judge_chain(value: Any, name: str) -> list[dict[str, Any]]:
    if not isinstance(value, list) or len(value) > MAX_MANAGEMENT_ITEMS:
        raise McpFailure("schema_error", f"ModelWarden returned invalid {name}")
    result: list[dict[str, Any]] = []
    for item_raw in value:
        item = _management_closed_object(item_raw, name, {"index", "kind", "provider_ref"})
        index = _management_int_field(item, "index", f"{name}.index")
        if index is None or index > MAX_U64:
            raise McpFailure("schema_error", f"ModelWarden returned invalid {name}.index")
        provider_ref = item["provider_ref"]
        if provider_ref is not None:
            provider_ref = _provider_ref(provider_ref)
        result.append({"index": index, "kind": _bounded_management_string(item["kind"], f"{name}.kind"), "provider_ref": provider_ref})
    return result


def _preview_path_identifier(
    path: Any,
    prefix: str,
    name: str,
    *,
    pattern: re.Pattern[str] | None = None,
) -> str:
    try:
        bounded_path = _bounded_management_string(path, "preview path")
    except McpFailure as error:
        raise McpFailure("schema_error", "ModelWarden returned an invalid preview path") from error

    exact_prefix = f"{prefix}."
    if not bounded_path.startswith(exact_prefix):
        raise McpFailure("schema_error", "ModelWarden returned an invalid preview path")

    identifier = bounded_path[len(exact_prefix) :]
    try:
        return _bounded_management_string(identifier, name, pattern=pattern)
    except McpFailure as error:
        raise McpFailure("schema_error", "ModelWarden returned an invalid preview path") from error


def _preview_value(operation: str, path: str, value: Any, side: str) -> Any:
    if operation in {"route_bindings", "route_order"}:
        _preview_path_identifier(path, "routes", "route preview identifier", pattern=ALIAS_PATTERN)
        return _preview_route_bindings(value, f"preview {side}")
    if operation in {"alias_set", "alias_delete"}:
        _preview_path_identifier(path, "aliases", "alias preview identifier", pattern=ALIAS_PATTERN)
        if value is None:
            return None
        return _preview_identifier(value, f"preview {side}")
    if operation == "heuristics_tuning":
        if path != "policy.heuristics":
            raise McpFailure("schema_error", "ModelWarden returned an invalid heuristic preview path")
        return _preview_heuristics(value, f"preview {side}")
    if operation == "judge_settings":
        if path != "policy.judge":
            raise McpFailure("schema_error", "ModelWarden returned an invalid Judge preview path")
        return _preview_judge(value, f"preview {side}")
    if operation == "judge_chain":
        if path != "policy.judge.provider_chain":
            raise McpFailure("schema_error", "ModelWarden returned an invalid Judge-chain preview path")
        return _preview_judge_chain(value, f"preview {side}")
    if operation == "approval_decide":
        if not re.fullmatch(r"approvals\.[0-9a-f]{12}", path):
            raise McpFailure("schema_error", "ModelWarden returned an invalid approval preview path")
        key = "state" if side == "before" else "decision"
        result = _management_closed_object(value, f"preview {side}", {key})
        safe = _bounded_management_string(result[key], f"preview {side}.{key}")
        if side == "after" and safe not in {"approve", "deny"}:
            raise McpFailure("schema_error", "ModelWarden returned an invalid approval decision")
        result[key] = safe
        return result
    if operation == "credentials_reload":
        _preview_path_identifier(path, "credentials.accounts", "credential preview account_id")
        result = _management_closed_object(value, f"preview {side}", {"state"})
        result["state"] = _bounded_management_string(result["state"], f"preview {side}.state")
        return result
    if operation == "provider_health_refresh":
        if path != "health.generation":
            raise McpFailure("schema_error", "ModelWarden returned an invalid health preview path")
        generation = _management_int_field({"value": value}, "value", f"preview {side}")
        if generation is None or generation > MAX_U64:
            raise McpFailure("schema_error", f"ModelWarden returned invalid preview {side}")
        return generation
    raise McpFailure("schema_error", "ModelWarden returned an unsupported preview operation")


def _project_management_preview(
    value: Any,
    operation: str,
    expected_revision: str,
    expected_payload: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    body = _management_object(value, "management preview")
    if body.get("ok") is False:
        raise _failure_from_http(400, body)
    if set(body) != {"ok", "operation", "requires_confirmation", "confirmation_id", "action_id", "payload_digest", "revision", "expires_at", "changes", "warnings", "entitlement"}:
        raise McpFailure("schema_error", "ModelWarden returned an invalid management preview shape")
    if body.get("ok") is not True:
        raise McpFailure("schema_error", "ModelWarden preview did not confirm success")
    if body.get("operation") != operation:
        raise McpFailure("schema_error", "ModelWarden preview operation does not match the request")
    if body.get("requires_confirmation") is not True:
        raise McpFailure("schema_error", "ModelWarden management previews must require confirmation")
    confirmation_id = _bounded_management_string(body.get("confirmation_id"), "confirmation_id", pattern=OPAQUE_REF_PATTERN)
    action_id = _bounded_management_string(body.get("action_id"), "action_id", pattern=ACTION_ID_PATTERN)
    payload_digest = _management_digest(body.get("payload_digest"))
    revision = _management_revision(body.get("revision"), "preview revision")
    if revision != expected_revision:
        raise McpFailure("stale_revision", "ModelWarden preview revision does not match the expected revision")
    expires_at = body.get("expires_at")
    if isinstance(expires_at, bool) or not isinstance(expires_at, int) or not -(1 << 63) <= expires_at <= (1 << 63) - 1:
        raise McpFailure("schema_error", "ModelWarden returned an invalid preview expiry")
    changes = body["changes"]
    warnings = body["warnings"]
    if not isinstance(changes, list) or len(changes) != 1:
        raise McpFailure("schema_error", "ModelWarden returned invalid preview changes")
    if not isinstance(warnings, list) or len(warnings) > MAX_MANAGEMENT_ITEMS or not all(isinstance(item, str) for item in warnings):
        raise McpFailure("schema_error", "ModelWarden returned invalid preview warnings")
    safe_changes: list[dict[str, Any]] = []
    for change_raw in changes:
        change = _management_object(change_raw, "preview change")
        if set(change) != {"path", "before", "after"}:
            raise McpFailure("schema_error", "ModelWarden returned unknown preview change fields")
        path = _bounded_management_string(change.get("path"), "preview path")
        if expected_payload is not None:
            if operation in {"route_bindings", "route_order"} and path != f"routes.{expected_payload.get('route')}":
                raise McpFailure("schema_error", "ModelWarden preview route does not match the request")
            if operation in {"alias_set", "alias_delete"} and path != f"aliases.{expected_payload.get('alias')}":
                raise McpFailure("schema_error", "ModelWarden preview alias does not match the request")
            if operation == "credentials_reload" and path != f"credentials.accounts.{expected_payload.get('account_id')}":
                raise McpFailure("schema_error", "ModelWarden preview credential identity does not match the request")
            if operation == "approval_decide":
                token = expected_payload.get("token")
                if not isinstance(token, str) or path != f"approvals.{hashlib.sha256(token.encode('utf-8')).hexdigest()[:12]}":
                    raise McpFailure("schema_error", "ModelWarden preview approval identity does not match the request")
        selected: dict[str, Any] = {"path": path, "before": _preview_value(operation, path, change["before"], "before"), "after": _preview_value(operation, path, change["after"], "after")}
        safe_changes.append(selected)
    result: dict[str, Any] = {
        "ok": True,
        "operation": operation,
        "requires_confirmation": True,
        "confirmation_id": confirmation_id,
        "action_id": action_id,
        "payload_digest": payload_digest,
        "revision": revision,
        "expires_at": expires_at,
        "changes": safe_changes,
        "warnings": [_bounded_management_string(item, "preview warning") for item in warnings],
    }
    result["entitlement"] = _project_management_preview_entitlement(body["entitlement"])
    return result


def _health_identity_key(entry: Mapping[str, Any]) -> tuple[Any, ...]:
    identity = entry["identity"]
    if identity["kind"] == "catalog":
        return ("catalog", identity["provider_ref"])
    return ("inline", identity["route_name"], identity["index"])


def _health_expected_keys(snapshot: Mapping[str, Any]) -> set[tuple[Any, ...]]:
    keys = {_health_identity_key(entry) for entry in snapshot["health"]["entries"]}
    keys.update(("catalog", provider_ref) for provider_ref in snapshot["provider_refs"])
    for route in snapshot["routes"]:
        route_name = route["name"]
        for index, binding in enumerate(route["bindings"]):
            if binding["provider_ref"] is None:
                # ProviderHealthIdentity::Inline serializes as the closed
                # object {kind, route_name, index}; keep the same identity
                # tuple even when the pre-refresh cache has no entry yet.
                keys.add(("inline", route_name, index))
    return keys


def _health_generation_ready(snapshot: Mapping[str, Any], target_generation: int, expected_keys: set[tuple[Any, ...]]) -> bool:
    if snapshot["health"]["generation"] < target_generation:
        return False
    entries = {_health_identity_key(entry): entry for entry in snapshot["health"]["entries"]}
    if not expected_keys:
        # An empty configured inventory and empty health cache is the only
        # safe no-probe success. A non-empty inventory must eventually expose
        # entries at the target generation.
        return not snapshot["provider_refs"] and not entries
    return all(key in entries and entries[key]["generation"] >= target_generation for key in expected_keys)


def _poll_health_generation(
    settings: Settings,
    snapshot: dict[str, Any],
    target_generation: int,
    expected_keys: set[tuple[Any, ...]],
    *,
    deadline: float,
    action_id: str,
) -> dict[str, Any]:
    while not _health_generation_ready(snapshot, target_generation, expected_keys):
        remaining = deadline - time.monotonic()
        if remaining < HEALTH_POLL_INTERVAL_SECONDS:
            raise McpFailure("apply_unknown", "provider health entries did not reach the confirmed generation", action_id=action_id)
        time.sleep(min(HEALTH_POLL_INTERVAL_SECONDS, max(0.0, remaining)))
        try:
            snapshot = _management_snapshot(settings, deadline=deadline)
        except McpFailure as failure:
            raise McpFailure("apply_unknown", "provider health post-action snapshot is unavailable", action_id=action_id) from failure
    return snapshot


def _remember_preview(
    preview: Mapping[str, Any],
    operation: str,
    payload: Mapping[str, Any],
    expected_revision: str,
    expected_provider_revision: str | None,
    health_expected_keys: set[tuple[Any, ...]] | None = None,
) -> None:
    confirmation_id = preview["confirmation_id"]
    health_pre_generation = None
    health_target_generation = None
    if operation == "provider_health_refresh":
        health_changes = [item for item in preview["changes"] if item["path"] == "health.generation"]
        if len(health_changes) != 1 or not isinstance(health_changes[0]["before"], int) or not isinstance(health_changes[0]["after"], int):
            raise McpFailure("schema_error", "provider health preview does not contain one generation transition")
        health_pre_generation = health_changes[0]["before"]
        health_target_generation = health_changes[0]["after"]
        if health_target_generation <= health_pre_generation:
            raise McpFailure("stale_revision", "provider health preview generation does not advance")
    with _PREVIEW_BINDINGS_LOCK:
        # R8-52: purge expired bindings on every insertion.
        now_ts = time.time()
        for expired_id in [k for k, v in _PREVIEW_BINDINGS.items() if now_ts >= v["expires_at"]]:
            _PREVIEW_BINDINGS.pop(expired_id, None)
        if len(_PREVIEW_BINDINGS) >= MAX_MANAGEMENT_ITEMS:
            oldest = next(iter(_PREVIEW_BINDINGS))
            _PREVIEW_BINDINGS.pop(oldest, None)
        _PREVIEW_BINDINGS[confirmation_id] = {
            "action_id": preview["action_id"],
            "operation": operation,
            "payload_digest": preview["payload_digest"],
            "expected_revision": expected_revision,
            "expected_provider_revision": expected_provider_revision,
            "expires_at": float(preview["expires_at"]),
            "payload": dict(payload),
            "health_pre_generation": health_pre_generation,
            "health_target_generation": health_target_generation,
            "health_expected_keys": set(health_expected_keys or set()),
        }


def _take_preview_binding(confirmation_id: str, operation: str, payload: Mapping[str, Any], expected_revision: str, payload_digest: str, expected_provider_revision: str | None) -> dict[str, Any]:
    with _PREVIEW_BINDINGS_LOCK:
        binding = _PREVIEW_BINDINGS.get(confirmation_id)
        if binding is None:
            raise McpFailure("stale_confirmation", "confirmation is unknown; preview the operation again")
        if time.time() >= binding["expires_at"]:
            _PREVIEW_BINDINGS.pop(confirmation_id, None)
            raise McpFailure("stale_confirmation", "confirmation has expired; preview the operation again")
        if binding["operation"] != operation or binding["expected_revision"] != expected_revision or binding["expected_provider_revision"] != expected_provider_revision:
            raise McpFailure("stale_confirmation", "confirmation is bound to a different operation or revision")
        if binding["payload_digest"] != payload_digest or binding["payload"] != dict(payload):
            raise McpFailure("stale_confirmation", "confirmation payload does not match the preview")
        _PREVIEW_BINDINGS.pop(confirmation_id, None)
        return dict(binding)


def _project_management_receipt(
    value: Any,
    operation: str | None = None,
    *,
    expected_action_id: str | None = None,
    expected_revision: str | None = None,
    require_config_revision: bool = False,
    mismatch_code: str = "schema_error",
) -> dict[str, Any]:
    body = _management_object(value, "management action")
    if body.get("ok") is False:
        raise _failure_from_http(400, body)
    receipt_value = body.get("receipt", body)
    receipt = _management_closed_object(
        receipt_value,
        "management receipt",
        {
            "action_id", "operation", "result", "actor", "before_revision", "after_revision",
            "audit_event_id", "persistence", "runtime", "restart_required", "timestamp",
        },
    )
    action_id = _bounded_management_string(receipt.get("action_id"), "action_id", pattern=ACTION_ID_PATTERN)
    if expected_action_id is not None and action_id != expected_action_id:
        raise McpFailure(mismatch_code, "ModelWarden receipt action_id does not match the reserved action", action_id=expected_action_id)
    receipt_operation = _bounded_management_string(receipt.get("operation"), "receipt operation")
    if receipt_operation not in MANAGEMENT_OPERATIONS:
        raise McpFailure("schema_error", "ModelWarden returned an unknown receipt operation")
    if operation is not None and receipt_operation != operation:
        raise McpFailure("schema_error", "ModelWarden receipt operation does not match the request")
    result = _bounded_management_string(receipt.get("result"), "receipt result")
    if result == "unknown":
        raise McpFailure("apply_unknown", "ModelWarden operation outcome is unknown; query the action receipt", action_id=action_id)
    if result not in {"applied", "rejected"}:
        raise McpFailure("schema_error", "ModelWarden returned an invalid receipt result")
    actor_raw = _management_closed_object(receipt["actor"], "receipt actor", {"kind"})
    actor_kind = _bounded_management_string(actor_raw.get("kind"), "receipt actor kind")
    if actor_kind not in {"admin_bearer", "dashboard_session"}:
        raise McpFailure("schema_error", "ModelWarden returned an invalid receipt actor")
    persistence = _bounded_management_string(receipt.get("persistence"), "receipt persistence")
    runtime = _bounded_management_string(receipt.get("runtime"), "receipt runtime")
    if persistence not in {"committed", "not_committed", "unknown"} or runtime not in {"applied", "not_applied", "unknown"}:
        raise McpFailure("schema_error", "ModelWarden returned invalid receipt state")
    if result == "applied":
        expected_persistence = "not_committed" if receipt_operation in NON_COMMITTED_APPLY_OPERATIONS else "committed"
        if persistence != expected_persistence or runtime != "applied":
            raise McpFailure("apply_unknown", "ModelWarden receipt does not prove the expected runtime apply", action_id=action_id)
    elif result == "rejected" and (persistence != "not_committed" or runtime != "not_applied"):
        raise McpFailure("schema_error", "ModelWarden returned invalid rejected receipt state")
    elif result == "unknown" and (persistence != "unknown" or runtime != "unknown"):
        raise McpFailure("schema_error", "ModelWarden returned invalid unknown receipt state")
    audit_event_id = _bounded_management_string(receipt.get("audit_event_id"), "audit event id", pattern=ACTION_ID_PATTERN)
    for key in ("before_revision", "after_revision"):
        revision = receipt.get(key)
        if revision is not None:
            _management_revision(revision, f"receipt {key}")
    before_revision = receipt.get("before_revision")
    after_revision = receipt.get("after_revision")
    if result == "applied" and require_config_revision:
        if (
            after_revision is None
            or (expected_revision is not None and before_revision != expected_revision)
            or (receipt_operation in CONFIG_MUTATION_OPERATIONS and before_revision is not None and before_revision == after_revision)
        ):
            raise McpFailure(mismatch_code, "config mutation receipt does not prove the expected revision transition", action_id=expected_action_id or action_id)
    if not isinstance(receipt.get("restart_required"), bool):
        raise McpFailure("schema_error", "ModelWarden returned an invalid restart flag")
    timestamp = receipt.get("timestamp")
    if isinstance(timestamp, bool) or not isinstance(timestamp, int) or not -(1 << 63) <= timestamp <= (1 << 63) - 1:
        raise McpFailure("schema_error", "ModelWarden returned an invalid receipt timestamp")
    projected = {
        "action_id": action_id,
        "operation": receipt_operation,
        "result": result,
        "actor": {"kind": actor_kind},
        "before_revision": before_revision,
        "after_revision": after_revision,
        "audit_event_id": audit_event_id,
        "persistence": persistence,
        "runtime": runtime,
        "restart_required": receipt["restart_required"],
        "timestamp": timestamp,
    }
    return projected


def _management_preview(
    settings: Settings,
    operation: str,
    payload: Mapping[str, Any],
    expected_revision: str,
    *,
    deadline: float,
    expected_provider_revision: str | None = None,
) -> dict[str, Any]:
    body: dict[str, Any] = {
        "operation": operation,
        "payload": dict(payload),
        "expected_revision": expected_revision,
    }
    response = _request(settings, "POST", MANAGEMENT_PREVIEW_PATH, deadline=deadline, admin=True, body=body)
    try:
        return _project_management_preview(response.value, operation, expected_revision, payload)
    except McpFailure as failure:
        if failure.code == "invalid_arguments":
            raise McpFailure("schema_error", "ModelWarden returned an invalid management preview") from failure
        raise


def _management_apply(
    settings: Settings,
    operation: str,
    payload: Mapping[str, Any],
    expected_revision: str,
    confirmation_id: str,
    payload_digest: str,
    action_id: str,
    *,
    deadline: float,
    expected_provider_revision: str | None = None,
) -> dict[str, Any]:
    if operation == "credentials_reload" and payload.get("provider_revision") != expected_provider_revision:
        raise McpFailure("stale_confirmation", "credential provider revision is not bound to the preview payload")
    body: dict[str, Any] = {
        "operation": operation,
        "payload": dict(payload),
        "confirmation_id": confirmation_id,
        "payload_digest": payload_digest,
        "expected_revision": expected_revision,
        "confirmation": "user_confirmed",
    }
    headers: dict[str, str] = {}
    if operation in CONFIG_MUTATION_OPERATIONS:
        headers["If-Match"] = f'"{expected_revision}"'
    if expected_provider_revision is not None:
        headers["If-Provider-Match"] = expected_provider_revision
    try:
        response = _request(
            settings,
            "POST",
            MANAGEMENT_APPLY_PATH,
            deadline=deadline,
            admin=True,
            body=body,
            headers_extra=headers,
        )
    except McpFailure as failure:
        if failure.code in {"timeout", "unavailable", "http_error", "redirect_rejected", "response_too_large", "schema_error"}:
            details = dict(failure.details)
            details.setdefault("action_id", action_id)
            raise McpFailure(
                "apply_unknown",
                "ModelWarden operation outcome is unknown; query the action receipt",
                **details,
            ) from failure
        raise
    try:
        envelope = _management_closed_object(response.value, "management apply response", {"ok", "action_id", "operation_result", "snapshot", "receipt"})
        if envelope["ok"] is not True:
            raise McpFailure("schema_error", "ModelWarden apply response did not confirm success")
        response_action_id = _bounded_management_string(envelope["action_id"], "apply action_id", pattern=ACTION_ID_PATTERN)
        if response_action_id != action_id:
            raise McpFailure("apply_unknown", "ModelWarden apply response action_id does not match the reserved action", action_id=action_id)
        if operation == "provider_health_refresh":
            operation_result_raw = _management_closed_object(
                envelope["operation_result"],
                "management health operation result",
                {"health_generation"},
            )
            health_generation = _management_int_field(
                operation_result_raw,
                "health_generation",
                "confirmed health generation",
            )
            if health_generation is None or health_generation > MAX_U64:
                raise McpFailure("schema_error", "ModelWarden returned an invalid confirmed health generation")
            operation_result: dict[str, Any] | None = {"health_generation": health_generation}
        else:
            if envelope["operation_result"] is not None:
                raise McpFailure("schema_error", "ModelWarden returned an invalid non-health operation result")
            operation_result = None
        snapshot = _project_management_snapshot(envelope["snapshot"])
        receipt = _project_management_receipt(
            {"receipt": envelope["receipt"]},
            operation,
            expected_action_id=action_id,
            expected_revision=expected_revision,
            require_config_revision=operation in CONFIG_MUTATION_OPERATIONS,
            mismatch_code="apply_unknown",
        )
        return {"receipt": receipt, "snapshot": snapshot, "operation_result": operation_result}
    except McpFailure as failure:
        # Receipt validation consumes an HTTP response, so malformed fields
        # are response schema errors even though the shared bounded-string
        # helper is also used for user arguments.
        if failure.code in {"invalid_arguments", "schema_error", "stale_revision", "apply_unknown"}:
            details = dict(failure.details)
            details.setdefault("action_id", action_id)
            raise McpFailure(
                "apply_unknown",
                "ModelWarden operation outcome is unknown; query the action receipt",
                **details,
            ) from failure
        raise


def _management_action_status(settings: Settings, action_id: str, *, deadline: float) -> dict[str, Any]:
    safe_action_id = _bounded_management_string(action_id, "action_id", pattern=ACTION_ID_PATTERN)
    path = MANAGEMENT_ACTION_PATH.format(quote(safe_action_id, safe=""))
    response = _request(settings, "GET", path, deadline=deadline, admin=True)
    try:
        envelope = _management_closed_object(response.value, "management action-status response", {"ok", "receipt"})
        if envelope["ok"] is not True:
            raise McpFailure("schema_error", "ModelWarden action-status response did not confirm success")
        raw_receipt = envelope["receipt"]
        raw_operation = raw_receipt.get("operation") if isinstance(raw_receipt, dict) else None
        return _project_management_receipt(
            {"receipt": raw_receipt},
            expected_action_id=safe_action_id,
            require_config_revision=raw_operation in CONFIG_MUTATION_OPERATIONS,
            mismatch_code="action_status_mismatch",
        )
    except McpFailure as failure:
        if failure.code == "invalid_arguments":
            raise McpFailure("schema_error", "ModelWarden returned an invalid action receipt") from failure
        raise


def _snapshot_route(snapshot: Mapping[str, Any], route_name: str) -> dict[str, Any]:
    for route in snapshot["routes"]:
        if route["name"] == route_name:
            return route
    raise McpFailure("invalid_arguments", "route is not present in the management snapshot")


def _snapshot_provider_refs(snapshot: Mapping[str, Any]) -> set[str]:
    return set(snapshot["provider_refs"])


def _route_name(value: Any, name: str = "route") -> str:
    return _bounded_management_string(value, name, pattern=ALIAS_PATTERN)


def _provider_ref(value: Any) -> str:
    result = _bounded_management_string(value, "provider_ref")
    if len(result.encode("utf-8")) > 128:
        raise McpFailure("invalid_arguments", "provider_ref exceeds 128 UTF-8 bytes")
    return result


def _management_bindings(value: Any) -> list[dict[str, Any]]:
    if not isinstance(value, list) or not value or len(value) > MAX_MANAGEMENT_ITEMS:
        raise McpFailure("invalid_arguments", "bindings must contain between 1 and 50 entries")
    result: list[dict[str, Any]] = []
    seen: set[str] = set()
    for item in value:
        binding = _management_object(item, "binding argument")
        if set(binding) != {"provider_ref", "priority"}:
            raise McpFailure("invalid_arguments", "bindings accept only provider_ref and priority")
        provider_ref = _provider_ref(binding["provider_ref"])
        priority = binding["priority"]
        if isinstance(priority, bool) or not isinstance(priority, int) or not 0 <= priority <= MAX_U32:
            raise McpFailure("invalid_arguments", f"binding priority must be an integer from 0 to {MAX_U32}")
        if provider_ref in seen:
            raise McpFailure("invalid_arguments", "bindings must not repeat a provider_ref")
        seen.add(provider_ref)
        result.append({"provider_ref": provider_ref, "priority": priority})
    return result


def _management_route_bindings(arguments: Mapping[str, Any], snapshot: Mapping[str, Any]) -> tuple[dict[str, Any], str, bool, str | None, str | None]:
    _management_arguments(
        arguments,
        required={"route", "bindings", "expected_revision"},
        allowed={"route", "bindings", "expected_revision", "confirm", "confirmation_id", "payload_digest"},
    )
    route = _route_name(arguments["route"])
    route_state = _snapshot_route(snapshot, route)
    bindings = _management_bindings(arguments["bindings"])
    known_refs = _snapshot_provider_refs(snapshot)
    if any(binding["provider_ref"] not in known_refs for binding in bindings):
        raise McpFailure("invalid_arguments", "bindings may reference only providers in the management snapshot")
    expected_revision = _management_revision(arguments["expected_revision"])
    confirm, confirmation_id, digest = _confirmation_arguments(arguments)
    if expected_revision != snapshot["revision"]:
        raise McpFailure("stale_revision", "management snapshot is stale; refresh before preview", current_revision=snapshot["revision"])
    if route_state["name"] != route:
        raise McpFailure("invalid_arguments", "route is not present in the management snapshot")
    return {"route": route, "bindings": bindings}, expected_revision, confirm, confirmation_id, digest


def _management_route_order(arguments: Mapping[str, Any], snapshot: Mapping[str, Any]) -> tuple[dict[str, Any], str, bool, str | None, str | None]:
    _management_arguments(
        arguments,
        required={"route", "binding_indices", "expected_revision"},
        allowed={"route", "binding_indices", "expected_revision", "confirm", "confirmation_id", "payload_digest"},
    )
    route = _route_name(arguments["route"])
    route_state = _snapshot_route(snapshot, route)
    raw_indices = arguments["binding_indices"]
    if not isinstance(raw_indices, list) or len(raw_indices) != len(route_state["bindings"]) or len(raw_indices) > MAX_MANAGEMENT_ITEMS:
        raise McpFailure("invalid_arguments", "binding_indices must reorder every current binding exactly once")
    indices: list[int] = []
    for index in raw_indices:
        if isinstance(index, bool) or not isinstance(index, int) or index < 0:
            raise McpFailure("invalid_arguments", "binding_indices must be non-negative integers")
        indices.append(index)
    if indices != list(range(len(route_state["bindings"]))) and sorted(indices) != list(range(len(route_state["bindings"]))):
        raise McpFailure("invalid_arguments", "binding_indices must contain every current index exactly once")
    expected_revision = _management_revision(arguments["expected_revision"])
    confirm, confirmation_id, digest = _confirmation_arguments(arguments)
    if expected_revision != snapshot["revision"]:
        raise McpFailure("stale_revision", "management snapshot is stale; refresh before preview", current_revision=snapshot["revision"])
    return {"route": route, "binding_indices": indices}, expected_revision, confirm, confirmation_id, digest


def _management_alias(arguments: Mapping[str, Any], snapshot: Mapping[str, Any]) -> tuple[dict[str, Any], str, bool, str | None, str | None]:
    _management_arguments(
        arguments,
        required={"operation", "alias", "expected_revision"},
        allowed={"operation", "alias", "target", "expected_revision", "confirm", "confirmation_id", "payload_digest"},
    )
    operation = arguments["operation"]
    if operation not in {"set", "delete"}:
        raise McpFailure("invalid_arguments", "alias operation must be set or delete")
    alias = _bounded_management_string(arguments["alias"], "alias", pattern=ALIAS_PATTERN)
    expected_revision = _management_revision(arguments["expected_revision"])
    confirm, confirmation_id, digest = _confirmation_arguments(arguments)
    if expected_revision != snapshot["revision"]:
        raise McpFailure("stale_revision", "management snapshot is stale; refresh before preview", current_revision=snapshot["revision"])
    if operation == "set":
        target = _route_name(arguments.get("target"), "alias target")
        _snapshot_route(snapshot, target)
        payload = {"alias": alias, "target": target}
    else:
        if alias not in snapshot["aliases"]:
            raise McpFailure("invalid_arguments", "alias is not present in the management snapshot")
        if arguments.get("target") is not None:
            raise McpFailure("invalid_arguments", "alias delete does not accept target")
        payload = {"alias": alias}
    return payload, expected_revision, confirm, confirmation_id, digest


def _management_heuristics(arguments: Mapping[str, Any]) -> tuple[dict[str, Any], str, bool, str | None, str | None]:
    _management_arguments(
        arguments,
        required={"expected_revision"},
        allowed={"unjudged_flag_action", "pattern_tiers", "expected_revision", "confirm", "confirmation_id", "payload_digest"},
    )
    payload: dict[str, Any] = {}
    if "unjudged_flag_action" in arguments:
        action = _bounded_management_string(arguments["unjudged_flag_action"], "unjudged_flag_action")
        if action not in {"allow", "deny", "ask"}:
            raise McpFailure("invalid_arguments", "unjudged_flag_action must be allow, deny, or ask")
        payload["unjudged_flag_action"] = action
    if "pattern_tiers" in arguments:
        tiers_raw = arguments["pattern_tiers"]
        if not isinstance(tiers_raw, dict) or not tiers_raw or len(tiers_raw) > MAX_MANAGEMENT_PATTERN_TIERS:
            raise McpFailure("invalid_arguments", "pattern_tiers must contain between 1 and 50 entries")
        tiers: dict[str, str] = {}
        for pattern_name, tier in tiers_raw.items():
            key = _bounded_management_string(pattern_name, "pattern name")
            value = _bounded_management_string(tier, "pattern tier")
            if value not in {"block", "judge", "off"}:
                raise McpFailure("invalid_arguments", "pattern tier must be block, judge, or off")
            tiers[key] = value
        payload["pattern_tiers"] = tiers
    if not payload:
        raise McpFailure("invalid_arguments", "at least one heuristic field is required")
    expected_revision = _management_revision(arguments["expected_revision"])
    confirm, confirmation_id, digest = _confirmation_arguments(arguments)
    return payload, expected_revision, confirm, confirmation_id, digest


JUDGE_SETTING_STRING_FIELDS = {"on_error", "review_policy"}
JUDGE_SETTING_INT_FIELDS = {"timeout_ms", "max_retries", "context_messages", "context_token_budget", "script_inspection_lines", "tool_part_truncation", "self_consistency_retries", "max_tokens"}
JUDGE_SETTING_BOOL_FIELDS = {"retry_on_rate_limit", "smart_mode", "include_tool_args", "self_consistency", "log_prompts"}
JUDGE_SETTING_U64_FIELDS = {"timeout_ms"}
JUDGE_SETTING_U32_FIELDS = JUDGE_SETTING_INT_FIELDS - JUDGE_SETTING_U64_FIELDS
# 0 or below means no limit for these three; the server stores them as 0.
JUDGE_SETTING_NO_LIMIT_FIELDS = {"context_messages", "script_inspection_lines", "tool_part_truncation"}
NO_LIMIT_MINIMUM = -(1 << 31)


def _management_judge_settings(arguments: Mapping[str, Any]) -> tuple[dict[str, Any], str, bool, str | None, str | None]:
    allowed = JUDGE_SETTING_STRING_FIELDS | JUDGE_SETTING_INT_FIELDS | JUDGE_SETTING_BOOL_FIELDS | {"confidence_rethreshold", "managed", "expected_revision", "confirm", "confirmation_id", "payload_digest"}
    _management_arguments(arguments, required={"expected_revision"}, allowed=allowed)
    payload: dict[str, Any] = {}
    for key in JUDGE_SETTING_STRING_FIELDS:
        if key in arguments:
            value = _bounded_management_string(arguments[key], f"judge.{key}")
            if key == "on_error" and value not in {"allow", "deny"}:
                raise McpFailure("invalid_arguments", "judge.on_error must be allow or deny")
            if key == "review_policy" and value not in {"flagged_only", "all_tools"}:
                raise McpFailure("invalid_arguments", "judge.review_policy must be flagged_only or all_tools")
            payload[key] = value
    for key in JUDGE_SETTING_INT_FIELDS:
        if key in arguments:
            value = arguments[key]
            maximum = MAX_U64 if key in JUDGE_SETTING_U64_FIELDS else MAX_U32
            minimum = 1 if key == "max_tokens" else NO_LIMIT_MINIMUM if key in JUDGE_SETTING_NO_LIMIT_FIELDS else 0
            if isinstance(value, bool) or not isinstance(value, int) or not minimum <= value <= maximum:
                raise McpFailure("invalid_arguments", f"judge.{key} must be an integer from {minimum} to {maximum}")
            payload[key] = value
    for key in JUDGE_SETTING_BOOL_FIELDS:
        if key in arguments:
            if not isinstance(arguments[key], bool):
                raise McpFailure("invalid_arguments", f"judge.{key} must be a boolean")
            payload[key] = arguments[key]
    if "confidence_rethreshold" in arguments:
        value = arguments["confidence_rethreshold"]
        if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
            raise McpFailure("invalid_arguments", "confidence_rethreshold must be a finite number")
        payload["confidence_rethreshold"] = value
    if "managed" in arguments:
        managed = _management_object(arguments["managed"], "managed Judge settings")
        if set(managed) - {"enabled", "model"} or not isinstance(managed.get("enabled"), bool):
            raise McpFailure("invalid_arguments", "managed accepts enabled and optional model")
        payload["managed"] = {"enabled": managed["enabled"]}
        if "model" in managed:
            payload["managed"]["model"] = _bounded_management_string(managed["model"], "managed Judge model")
    if not payload:
        raise McpFailure("invalid_arguments", "at least one Judge setting is required")
    expected_revision = _management_revision(arguments["expected_revision"])
    confirm, confirmation_id, digest = _confirmation_arguments(arguments)
    return payload, expected_revision, confirm, confirmation_id, digest


def _management_judge_chain(arguments: Mapping[str, Any], snapshot: Mapping[str, Any]) -> tuple[dict[str, Any], str, bool, str | None, str | None]:
    _management_arguments(
        arguments,
        required={"operation", "expected_revision"},
        allowed={"operation", "index", "to_index", "provider_ref", "expected_revision", "confirm", "confirmation_id", "payload_digest"},
    )
    operation = arguments["operation"]
    if operation not in {"move", "delete", "replace_provider_ref", "append_provider_ref"}:
        raise McpFailure("invalid_arguments", "unsupported Judge chain operation")
    chain = snapshot["policy"]["judge"].get("provider_chain", [])
    expected_revision = _management_revision(arguments["expected_revision"])
    confirm, confirmation_id, digest = _confirmation_arguments(arguments)
    if expected_revision != snapshot["revision"]:
        raise McpFailure("stale_revision", "management snapshot is stale; refresh before preview", current_revision=snapshot["revision"])
    if operation in {"move", "delete", "replace_provider_ref"}:
        index = arguments.get("index")
        if isinstance(index, bool) or not isinstance(index, int) or index < 0 or index >= len(chain):
            raise McpFailure("invalid_arguments", "Judge chain index is outside the snapshot")
    if operation == "move":
        to_index = arguments.get("to_index")
        if isinstance(to_index, bool) or not isinstance(to_index, int) or to_index < 0 or to_index >= len(chain):
            raise McpFailure("invalid_arguments", "Judge chain target index is outside the snapshot")
        payload = {"operation": "move", "from_index": index, "to_index": to_index}
    elif operation == "delete":
        payload = {"operation": "delete", "index": index}
    elif operation == "replace_provider_ref":
        provider_ref = _provider_ref(arguments.get("provider_ref"))
        if provider_ref not in _snapshot_provider_refs(snapshot):
            raise McpFailure("invalid_arguments", "Judge chain provider_ref is not in the management snapshot")
        payload = {"operation": "replace_provider_ref", "index": index, "provider_ref": provider_ref}
    else:
        provider_ref = _provider_ref(arguments.get("provider_ref"))
        if provider_ref not in _snapshot_provider_refs(snapshot):
            raise McpFailure("invalid_arguments", "Judge chain provider_ref is not in the management snapshot")
        payload = {"operation": "append_provider_ref", "provider_ref": provider_ref}
    return payload, expected_revision, confirm, confirmation_id, digest


def _project_pending(value: Any, settings: Settings) -> list[dict[str, Any]]:
    body = _management_object(value, "pending approvals")
    if body.get("ok") is False:
        raise _failure_from_http(400, body)
    pending_raw = body.get("pending")
    if not isinstance(pending_raw, list) or len(pending_raw) > MAX_MANAGEMENT_ITEMS:
        raise McpFailure("schema_error", "ModelWarden returned invalid pending approvals")
    result: list[dict[str, Any]] = []
    now = time.monotonic()
    with _APPROVAL_REFS_LOCK:
        _APPROVAL_REFS.clear()
        for item_raw in pending_raw:
            item = _management_object(item_raw, "pending approval")
            token = _bounded_management_string(item.get("token"), "approval token")
            state = _bounded_management_string(item.get("state"), "approval state")
            expires = item.get("expires_in_secs")
            if isinstance(expires, bool) or not isinstance(expires, (int, float)) or not math.isfinite(expires):
                raise McpFailure("schema_error", "ModelWarden returned an invalid approval expiry")
            approval_ref = "apr_" + secrets.token_urlsafe(18)
            _APPROVAL_REFS[approval_ref] = {
                "token": token,
                "expires_at": now + max(0.0, float(expires)),
                "state": state,
            }
            selected: dict[str, Any] = {
                "approval_ref": approval_ref,
                "state": state,
                "expires_in_secs": max(0, int(expires)),
            }
            # R8-45: check token reflection across ALL projected fields and include token in redactor secrets.
            if _value_contains_token(state, token):
                raise McpFailure("schema_error", "ModelWarden returned a raw approval token in pending details")
            secrets_list = tuple(secret for secret in (settings.admin_bearer, settings.client_api_key, token) if secret)
            for key in ("tool_name", "call_id", "session_id", "created_at"):
                if key in item:
                    if _value_contains_token(item[key], token):
                        raise McpFailure("schema_error", "ModelWarden returned a raw approval token in pending details")
                    selected[key] = _bounded_management_string(item[key], f"approval {key}")
            for key in ("args_redacted", "judge_reasoning"):
                if key in item:
                    raw = item[key]
                    if _value_contains_token(raw, token):
                        raise McpFailure("schema_error", "ModelWarden returned a raw approval token in pending details")
                    selected[key] = _redact(raw, secret_values=secrets_list)
            result.append(selected)
    return result


def _value_contains_token(value: Any, token: str) -> bool:
    if isinstance(value, str):
        return token in value
    if isinstance(value, dict):
        return any(_value_contains_token(key, token) or _value_contains_token(child, token) for key, child in value.items())
    if isinstance(value, list):
        return any(_value_contains_token(item, token) for item in value)
    return False


def _approval_record(approval_ref: str) -> dict[str, Any]:
    safe_ref = _bounded_management_string(approval_ref, "approval_ref", pattern=OPAQUE_REF_PATTERN)
    with _APPROVAL_REFS_LOCK:
        record = _APPROVAL_REFS.get(safe_ref)
        if record is None:
            raise McpFailure("stale_confirmation", "approval reference is unknown; refresh pending approvals")
        if time.monotonic() >= record["expires_at"]:
            _APPROVAL_REFS.pop(safe_ref, None)
            raise McpFailure("stale_confirmation", "approval reference has expired; refresh pending approvals")
        return dict(record)


def _management_operation(
    settings: Settings,
    tool_action: str,
    operation: str,
    payload: Mapping[str, Any],
    expected_revision: str,
    *,
    deadline: float,
    confirm: bool,
    confirmation_id: str | None,
    payload_digest: str | None,
    expected_provider_revision: str | None = None,
    health_expected_keys: set[tuple[Any, ...]] | None = None,
) -> dict[str, Any]:
    if not confirm:
        preview = _management_preview(
            settings,
            operation,
            payload,
            expected_revision,
            deadline=deadline,
            expected_provider_revision=expected_provider_revision,
        )
        _remember_preview(
            preview,
            operation,
            payload,
            expected_revision,
            expected_provider_revision,
            health_expected_keys,
        )
        return {"ok": True, "action": tool_action, "mode": "preview", "data": _safe_result(preview, settings)}
    if confirmation_id is None or payload_digest is None:
        raise McpFailure("invalid_arguments", "confirm=true requires confirmation_id and payload_digest")
    binding = _take_preview_binding(
        confirmation_id,
        operation,
        payload,
        expected_revision,
        payload_digest,
        expected_provider_revision,
    )
    applied = _management_apply(
        settings,
        operation,
        payload,
        expected_revision,
        confirmation_id,
        payload_digest,
        binding["action_id"],
        deadline=deadline,
        expected_provider_revision=expected_provider_revision,
    )
    receipt = applied["receipt"]
    snapshot = applied["snapshot"]
    if receipt["result"] == "rejected":
        raise McpFailure(
            "action_rejected",
            "ModelWarden rejected the confirmed management action",
            action_id=receipt["action_id"],
            operation=receipt["operation"],
        )
    after_revision = receipt.get("after_revision")
    if operation in CONFIG_MUTATION_OPERATIONS and (receipt.get("before_revision") != expected_revision or after_revision is None):
        raise McpFailure("apply_unknown", "config receipt does not prove the expected revision transition", action_id=receipt["action_id"])
    if after_revision is not None and after_revision != snapshot["revision"]:
        raise McpFailure("apply_unknown", "operation receipt and post-action snapshot disagree", action_id=receipt["action_id"])
    if operation == "provider_health_refresh":
        preview_generation = binding.get("health_pre_generation")
        operation_result = applied["operation_result"]
        actual_target_generation = (
            operation_result.get("health_generation")
            if isinstance(operation_result, dict)
            else None
        )
        if (
            not isinstance(preview_generation, int)
            or not isinstance(binding.get("health_target_generation"), int)
            or binding["health_target_generation"] <= preview_generation
            or not isinstance(actual_target_generation, int)
            or isinstance(actual_target_generation, bool)
            or actual_target_generation > MAX_U64
            or actual_target_generation <= preview_generation
        ):
            raise McpFailure("apply_unknown", "provider health preview generation binding is unavailable", action_id=receipt["action_id"])
        snapshot = _poll_health_generation(
            settings,
            snapshot,
            actual_target_generation,
            set(binding.get("health_expected_keys", set())),
            deadline=deadline,
            action_id=receipt["action_id"],
        )
    return {
        "ok": True,
        "action": tool_action,
        "mode": "applied",
        "receipt": _safe_result(receipt, settings),
        "data": _safe_result(snapshot, settings),
        "source": {"authority": "administrator", "revision": snapshot["revision"]},
    }


def _management_tool(action: str, arguments: Mapping[str, Any], *, settings: Settings, deadline: float) -> dict[str, Any]:
    if action == "snapshot":
        if arguments:
            raise McpFailure("invalid_arguments", "tool arguments are not supported")
        snapshot = _management_snapshot(settings, deadline=deadline)
        return {
            "ok": True,
            "action": "admin_snapshot",
            "data": _safe_result(snapshot, settings),
            "source": {"authority": "administrator", "revision": snapshot["revision"]},
        }

    if action == "action_status":
        _management_arguments(arguments, required={"action_id"}, allowed={"action_id"})
        receipt = _management_action_status(settings, arguments["action_id"], deadline=deadline)
        return {
            "ok": True,
            "action": "admin_action_status",
            "data": _safe_result(receipt, settings),
            "source": {"authority": "administrator", "action_id": receipt["action_id"]},
        }

    if action == "credentials_status":
        if arguments:
            raise McpFailure("invalid_arguments", "tool arguments are not supported")
        response = _get(settings, CREDENTIALS_STATUS_PATH, deadline=deadline, admin=True)
        data = _project_credentials_status(response.value)
        return {
            "ok": True,
            "action": "admin_credentials_status",
            "data": _safe_result(data, settings),
            "source": {"authority": "administrator", "revision": data["revision"]},
        }

    if action == "approval_pending":
        if arguments:
            raise McpFailure("invalid_arguments", "tool arguments are not supported")
        response = _get(settings, APPROVAL_PENDING_PATH, deadline=deadline, admin=True)
        pending = _project_pending(response.value, settings)
        return {"ok": True, "action": "admin_approval_pending", "data": _safe_result({"pending": pending}, settings)}

    if action == "approval_decide":
        _management_arguments(
            arguments,
            required={"approval_ref", "decision"},
            allowed={"approval_ref", "decision", "confirm", "confirmation_id", "payload_digest"},
        )
        record = _approval_record(arguments["approval_ref"])
        decision = arguments["decision"]
        if decision not in {"approve", "deny"}:
            raise McpFailure("invalid_arguments", "decision must be approve or deny")
        confirm, confirmation_id, digest = _confirmation_arguments(arguments)
        snapshot = _management_snapshot(settings, deadline=deadline)
        payload = {"token": record["token"], "decision": decision}
        result = _management_operation(
            settings,
            "admin_approval_decide",
            "approval_decide",
            payload,
            snapshot["revision"],
            deadline=deadline,
            confirm=confirm,
            confirmation_id=confirmation_id,
            payload_digest=digest,
        )
        if result.get("mode") == "applied":
            with _APPROVAL_REFS_LOCK:
                _APPROVAL_REFS.pop(arguments["approval_ref"], None)
        # Never allow the raw approval token to pass through a serializer even
        # if a future facade includes it in an otherwise redacted response.
        if _value_contains_token(result, record["token"]):
            raise McpFailure("schema_error", "ModelWarden returned an approval token")
        return result

    if action == "provider_health_refresh":
        _management_arguments(
            arguments,
            required=set(),
            allowed={"confirm", "confirmation_id", "payload_digest"},
        )
        confirm, confirmation_id, digest = _confirmation_arguments(arguments)
        snapshot = _management_snapshot(settings, deadline=deadline)
        result = _management_operation(
            settings,
            "admin_provider_health_refresh",
            "provider_health_refresh",
            {},
            snapshot["revision"],
            deadline=deadline,
            confirm=confirm,
            confirmation_id=confirmation_id,
            payload_digest=digest,
            health_expected_keys=_health_expected_keys(snapshot),
        )
        if result.get("mode") == "applied":
            result["data"]["health_generation"] = result["data"]["health"]["generation"]
        return result

    if action in {"route_bindings", "route_order", "alias", "judge_chain"}:
        snapshot = _management_snapshot(settings, deadline=deadline)
        if action == "route_bindings":
            payload, expected_revision, confirm, confirmation_id, digest = _management_route_bindings(arguments, snapshot)
            operation = "route_bindings"
            tool_action = "admin_route_bindings_apply"
        elif action == "route_order":
            payload, expected_revision, confirm, confirmation_id, digest = _management_route_order(arguments, snapshot)
            operation = "route_order"
            tool_action = "admin_route_order_apply"
        elif action == "alias":
            payload, expected_revision, confirm, confirmation_id, digest = _management_alias(arguments, snapshot)
            operation = "alias_set" if arguments["operation"] == "set" else "alias_delete"
            tool_action = "admin_alias_apply"
        else:
            payload, expected_revision, confirm, confirmation_id, digest = _management_judge_chain(arguments, snapshot)
            operation = "judge_chain"
            tool_action = "admin_judge_chain_apply"
        return _management_operation(
            settings,
            tool_action,
            operation,
            payload,
            expected_revision,
            deadline=deadline,
            confirm=confirm,
            confirmation_id=confirmation_id,
            payload_digest=digest,
        )

    if action in {"heuristics", "judge_settings"}:
        snapshot = _management_snapshot(settings, deadline=deadline)
        if action == "heuristics":
            payload, expected_revision, confirm, confirmation_id, digest = _management_heuristics(arguments)
            operation = "heuristics_tuning"
            tool_action = "admin_heuristics_apply"
        else:
            payload, expected_revision, confirm, confirmation_id, digest = _management_judge_settings(arguments)
            operation = "judge_settings"
            tool_action = "admin_judge_settings_apply"
        if expected_revision != snapshot["revision"]:
            raise McpFailure("stale_revision", "management snapshot is stale; refresh before preview", current_revision=snapshot["revision"])
        return _management_operation(
            settings,
            tool_action,
            operation,
            payload,
            expected_revision,
            deadline=deadline,
            confirm=confirm,
            confirmation_id=confirmation_id,
            payload_digest=digest,
        )

    if action == "credentials_reload":
        _management_arguments(
            arguments,
            required={"account_id", "expected_revision", "expected_provider_revision"},
            allowed={"account_id", "expected_revision", "expected_provider_revision", "confirm", "confirmation_id", "payload_digest"},
        )
        account_id = _bounded_management_string(arguments["account_id"], "account_id")
        expected_revision = _management_revision(arguments["expected_revision"])
        expected_provider_revision = _bounded_management_string(arguments["expected_provider_revision"], "expected_provider_revision")
        confirm, confirmation_id, digest = _confirmation_arguments(arguments)
        snapshot = _management_snapshot(settings, deadline=deadline)
        if expected_revision != snapshot["revision"]:
            raise McpFailure("stale_revision", "management snapshot is stale; refresh before preview", current_revision=snapshot["revision"])
        if expected_provider_revision != snapshot["credentials"]["provider_revision"]:
            raise McpFailure("stale_revision", "provider credential revision is stale; refresh before preview", current_provider_revision=snapshot["credentials"]["provider_revision"])
        account = next((item for item in snapshot["credentials"]["accounts"] if item["account_id"] == account_id), None)
        if account is None:
            raise McpFailure("invalid_arguments", "credential account is not present in the management snapshot")
        if account["mode"] != "referenced" or not account["can_reload"]:
            raise McpFailure("invalid_arguments", "credential account is not a reloadable static reference")
        return _management_operation(
            settings,
            "admin_credentials_reload",
            "credentials_reload",
            {"account_id": account_id, "provider_revision": expected_provider_revision},
            expected_revision,
            deadline=deadline,
            confirm=confirm,
            confirmation_id=confirmation_id,
            payload_digest=digest,
            expected_provider_revision=expected_provider_revision,
        )

    raise McpFailure("unknown_tool", "tool is not available")


# The only tool served on native Windows (see _platform_tool_specs).
WINDOWS_TOOL_NAMES = frozenset({"modelwarden_codex_hooks_mode"})

TOOL_SPECS: tuple[dict[str, Any], ...] = (
    {
        "name": "modelwarden_health",
        "description": "Read the public ModelWarden process health status.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
        "_path": "/health",
        "_schema": "health",
    },
    {
        "name": "modelwarden_models",
        "description": "Read the ModelWarden model and route catalog.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
        "_path": "/v1/models",
        "_schema": "models",
    },
    {
        "name": "modelwarden_provider_status",
        "description": "Read configured routes and cached provider health; requires administrator authority.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
        "_paths": (("/admin/api/v1/providers", "providers"), ("/admin/api/v1/providers/health", "provider_health")),
        "_admin": True,
    },
    {
        "name": "modelwarden_entitlements",
        "description": "Read current ModelWarden entitlement status; requires administrator authority.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
        "_path": "/admin/api/v1/entitlements",
        "_schema": "entitlements",
        "_admin": True,
    },
    {
        "name": "modelwarden_audit_recent",
        "description": "Read a bounded recent audit event page; requires administrator authority.",
        "inputSchema": {"type": "object", "properties": {"limit": {"type": "integer", "minimum": 1, "maximum": MAX_LIMIT}}, "additionalProperties": False},
        "_path": "/admin/api/v1/audit",
        "_schema": "audit",
        "_admin": True,
        "_limited": True,
    },
    {
        "name": "modelwarden_errors_recent",
        "description": "Read a bounded recent operational error page; requires administrator authority.",
        "inputSchema": {"type": "object", "properties": {"limit": {"type": "integer", "minimum": 1, "maximum": MAX_LIMIT}}, "additionalProperties": False},
        "_path": "/admin/api/v1/errors",
        "_schema": "errors",
        "_admin": True,
        "_limited": True,
    },
    {
        "name": "modelwarden_admin_snapshot",
        "description": "Read the fixed redacted ModelWarden management snapshot; requires administrator authority and never changes server state.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
        "_management": "snapshot",
    },
    {
        "name": "modelwarden_admin_action_status",
        "description": "Read one redacted ModelWarden management action receipt for recovery after an uncertain apply; requires administrator authority.",
        "inputSchema": {
            "type": "object",
            "properties": {"action_id": {"type": "string", "minLength": 1, "maxLength": 128}},
            "required": ["action_id"],
            "additionalProperties": False,
        },
        "_management": "action_status",
    },
    {
        "name": "modelwarden_admin_provider_health_refresh",
        "description": "Preview or explicitly confirm a bounded ModelWarden provider-health cache refresh; this does not restart the proxy or alter inference policy.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "confirm": {"type": "boolean", "default": False},
                "confirmation_id": {"type": ["string", "null"], "maxLength": 128, "default": None},
                "payload_digest": {"type": ["string", "null"], "pattern": "^[0-9a-f]{64}$", "default": None},
            },
            "additionalProperties": False,
        },
        "_management": "provider_health_refresh",
        "_mutating": True,
    },
    {
        "name": "modelwarden_admin_route_bindings_apply",
        "description": "Preview or explicitly confirm a CAS-bound replacement of one route's existing provider bindings; only safe provider references are accepted.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "route": {"type": "string", "minLength": 1, "maxLength": 64},
                "bindings": {
                    "type": "array", "minItems": 1, "maxItems": MAX_MANAGEMENT_ITEMS,
                    "items": {"type": "object", "properties": {
                        "provider_ref": {"type": "string", "minLength": 1, "maxLength": 128},
                        "priority": {"type": "integer", "minimum": 0, "maximum": MAX_U32},
                    }, "required": ["provider_ref", "priority"], "additionalProperties": False},
                },
                "expected_revision": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
                "confirm": {"type": "boolean", "default": False},
                "confirmation_id": {"type": ["string", "null"], "maxLength": 128, "default": None},
                "payload_digest": {"type": ["string", "null"], "pattern": "^[0-9a-f]{64}$", "default": None},
            },
            "required": ["route", "bindings", "expected_revision"],
            "additionalProperties": False,
        },
        "_management": "route_bindings",
        "_mutating": True,
    },
    {
        "name": "modelwarden_admin_route_order_apply",
        "description": "Preview or explicitly confirm a CAS-bound reorder of one route's existing provider bindings.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "route": {"type": "string", "minLength": 1, "maxLength": 64},
                "binding_indices": {"type": "array", "minItems": 1, "maxItems": MAX_MANAGEMENT_ITEMS, "items": {"type": "integer", "minimum": 0, "maximum": MAX_U64}},
                "expected_revision": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
                "confirm": {"type": "boolean", "default": False},
                "confirmation_id": {"type": ["string", "null"], "maxLength": 128, "default": None},
                "payload_digest": {"type": ["string", "null"], "pattern": "^[0-9a-f]{64}$", "default": None},
            },
            "required": ["route", "binding_indices", "expected_revision"],
            "additionalProperties": False,
        },
        "_management": "route_order",
        "_mutating": True,
    },
    {
        "name": "modelwarden_admin_alias_apply",
        "description": "Preview or explicitly confirm a CAS-bound route alias set or deletion; alias deletion receives a destructive host prompt.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "operation": {"type": "string", "enum": ["set", "delete"]},
                "alias": {"type": "string", "minLength": 1, "maxLength": 64},
                "target": {"type": ["string", "null"], "maxLength": 64, "default": None},
                "expected_revision": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
                "confirm": {"type": "boolean", "default": False},
                "confirmation_id": {"type": ["string", "null"], "maxLength": 128, "default": None},
                "payload_digest": {"type": ["string", "null"], "pattern": "^[0-9a-f]{64}$", "default": None},
            },
            "required": ["operation", "alias", "expected_revision"],
            "additionalProperties": False,
        },
        "_management": "alias",
        "_mutating": True,
        "_destructive": True,
    },
    {
        "name": "modelwarden_admin_heuristics_apply",
        "description": "Preview or explicitly confirm a CAS-bound typed heuristic policy change; the proxy remains the enforcement authority.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "unjudged_flag_action": {"type": "string", "enum": ["allow", "deny", "ask"]},
                "pattern_tiers": {"type": "object", "minProperties": 1, "maxProperties": MAX_MANAGEMENT_PATTERN_TIERS, "additionalProperties": {"type": "string", "enum": ["block", "judge", "off"]}},
                "expected_revision": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
                "confirm": {"type": "boolean", "default": False},
                "confirmation_id": {"type": ["string", "null"], "maxLength": 128, "default": None},
                "payload_digest": {"type": ["string", "null"], "pattern": "^[0-9a-f]{64}$", "default": None},
            },
            "required": ["expected_revision"],
            "additionalProperties": False,
        },
        "_management": "heuristics",
        "_mutating": True,
    },
    {
        "name": "modelwarden_admin_judge_settings_apply",
        "description": "Preview or explicitly confirm a CAS-bound typed subset of Judge settings; server-side advanced-debug, entitlement and validation gates remain authoritative.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "on_error": {"type": "string", "enum": ["allow", "deny"]},
                "timeout_ms": {"type": "integer", "minimum": 0, "maximum": MAX_U64},
                "max_retries": {"type": "integer", "minimum": 0, "maximum": MAX_U32},
                "retry_on_rate_limit": {"type": "boolean"},
                "review_policy": {"type": "string", "enum": ["flagged_only", "all_tools"]},
                "smart_mode": {"type": "boolean"},
                "context_messages": {"type": "integer", "minimum": NO_LIMIT_MINIMUM, "maximum": MAX_U32, "description": "0 or below means no limit."},
                "context_token_budget": {"type": "integer", "minimum": 0, "maximum": MAX_U32},
                "script_inspection_lines": {"type": "integer", "minimum": NO_LIMIT_MINIMUM, "maximum": MAX_U32, "description": "0 or below means no limit."},
                "include_tool_args": {"type": "boolean"},
                "tool_part_truncation": {"type": "integer", "minimum": NO_LIMIT_MINIMUM, "maximum": MAX_U32, "description": "0 or below means no limit."},
                "self_consistency": {"type": "boolean"},
                "self_consistency_retries": {"type": "integer", "minimum": 0, "maximum": MAX_U32},
                "confidence_rethreshold": {"type": "number"},
                "max_tokens": {"type": "integer", "minimum": 1, "maximum": MAX_U32},
                "log_prompts": {"type": "boolean"},
                "managed": {"type": "object", "properties": {"enabled": {"type": "boolean"}, "model": {"type": "string", "maxLength": MAX_MANAGEMENT_STRING_BYTES}}, "required": ["enabled"], "additionalProperties": False},
                "expected_revision": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
                "confirm": {"type": "boolean", "default": False},
                "confirmation_id": {"type": ["string", "null"], "maxLength": 128, "default": None},
                "payload_digest": {"type": ["string", "null"], "pattern": "^[0-9a-f]{64}$", "default": None},
            },
            "required": ["expected_revision"],
            "additionalProperties": False,
        },
        "_management": "judge_settings",
        "_mutating": True,
    },
    {
        "name": "modelwarden_admin_judge_chain_apply",
        "description": "Preview or explicitly confirm a CAS-bound Judge-chain move, delete, or existing-provider replacement/append; manual endpoint and key forms are rejected.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "operation": {"type": "string", "enum": ["move", "delete", "replace_provider_ref", "append_provider_ref"]},
                "index": {"type": "integer", "minimum": 0, "maximum": MAX_U64},
                "to_index": {"type": "integer", "minimum": 0, "maximum": MAX_U64},
                "provider_ref": {"type": "string", "maxLength": 128},
                "expected_revision": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
                "confirm": {"type": "boolean", "default": False},
                "confirmation_id": {"type": ["string", "null"], "maxLength": 128, "default": None},
                "payload_digest": {"type": ["string", "null"], "pattern": "^[0-9a-f]{64}$", "default": None},
            },
            "required": ["operation", "expected_revision"],
            "additionalProperties": False,
        },
        "_management": "judge_chain",
        "_mutating": True,
        "_destructive": True,
    },
    {
        "name": "modelwarden_admin_approval_pending",
        "description": "Read pending approvals with bounded redacted arguments and process-local opaque approval references; requires administrator authority.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
        "_management": "approval_pending",
    },
    {
        "name": "modelwarden_admin_approval_decide",
        "description": "Preview or explicitly confirm an operator approval decision using a fresh opaque reference from pending approvals; raw approval tokens are never accepted.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "approval_ref": {"type": "string", "minLength": 16, "maxLength": 128},
                "decision": {"type": "string", "enum": ["approve", "deny"]},
                "confirm": {"type": "boolean", "default": False},
                "confirmation_id": {"type": ["string", "null"], "maxLength": 128, "default": None},
                "payload_digest": {"type": ["string", "null"], "pattern": "^[0-9a-f]{64}$", "default": None},
            },
            "required": ["approval_ref", "decision"],
            "additionalProperties": False,
        },
        "_management": "approval_decide",
        "_mutating": True,
        "_destructive": True,
    },
    {
        "name": "modelwarden_admin_credentials_status",
        "description": "Read redacted credential-reference status and revisions; no key, path, environment name or OAuth token is returned.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
        "_management": "credentials_status",
    },
    {
        "name": "modelwarden_admin_credentials_reload",
        "description": "Preview or explicitly confirm reload of one existing static credential reference; no secret value is accepted or returned and OAuth/literal-key accounts are rejected.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "account_id": {"type": "string", "minLength": 1, "maxLength": 128},
                "expected_revision": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
                "expected_provider_revision": {"type": "string", "minLength": 1, "maxLength": MAX_MANAGEMENT_STRING_BYTES},
                "confirm": {"type": "boolean", "default": False},
                "confirmation_id": {"type": ["string", "null"], "maxLength": 128, "default": None},
                "payload_digest": {"type": ["string", "null"], "pattern": "^[0-9a-f]{64}$", "default": None},
            },
            "required": ["account_id", "expected_revision", "expected_provider_revision"],
            "additionalProperties": False,
        },
        "_management": "credentials_reload",
        "_mutating": True,
    },
    {
        "name": "modelwarden_codex_status",
        "description": "List selectable ModelWarden models and efforts and show profile activation status without exposing credentials; native Codex /status and account quota are available after deactivation and a new thread/process.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
        "_controller": "status",
    },
    {
        "name": "modelwarden_codex_setup",
        "description": "Install or update the ModelWarden Codex profile without changing native root config or models cache; use the explicit activate action for desktop/root activation.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "model": {"type": "string"},
                "effort": {"type": "string"},
                "refresh_interval_seconds": {
                    "type": "integer",
                    "minimum": modelwarden_codex.MIN_REFRESH_INTERVAL_SECONDS,
                    "maximum": modelwarden_codex.MAX_REFRESH_INTERVAL_SECONDS,
                    "default": modelwarden_codex.DEFAULT_REFRESH_INTERVAL_SECONDS,
                },
                "disable_auth": {
                    "type": "boolean",
                    "default": False,
                    "description": "Explicitly remove managed provider authentication; conflicts with configured client credential environment variables.",
                },
            },
            "required": ["model", "effort"],
            "additionalProperties": False,
        },
        "_controller": "setup",
        "_mutating": True,
    },
    {
        "name": "modelwarden_codex_select",
        "description": "Select an existing ModelWarden model and supported reasoning effort in the managed profile for a fresh Codex process or new thread.",
        "inputSchema": {
            "type": "object",
            "properties": {"model": {"type": "string"}, "effort": {"type": "string"}},
            "required": ["model", "effort"],
            "additionalProperties": False,
        },
        "_controller": "select",
        "_mutating": True,
    },
    {
        "name": "modelwarden_codex_refresh",
        "description": "Refresh the validated ModelWarden profile catalog now, preserving selected model and effort; a fresh process consumes catalog changes.",
        "inputSchema": {
            "type": "object",
            "properties": {"force": {"type": "boolean", "default": False}},
            "additionalProperties": False,
        },
        "_controller": "refresh",
        "_mutating": True,
    },
    {
        "name": "modelwarden_codex_activate",
        "description": "Atomically activate the managed ModelWarden profile in the desktop/root Codex config and capture the latest native root settings for restore.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
        "_controller": "activate",
        "_mutating": True,
    },
    {
        "name": "modelwarden_codex_deactivate",
        "description": "Atomically deactivate ModelWarden and restore the exact native managed root settings captured at activation; start a new Codex thread/process afterward.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
        "_controller": "deactivate",
        "_mutating": True,
    },
    {
        "name": "modelwarden_codex_uninstall",
        "description": "Remove the unchanged managed ModelWarden profile and artifacts, restoring the native root first when it is active.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
        "_controller": "uninstall",
        "_mutating": True,
        "_destructive": True,
    },
    {
        "name": "modelwarden_codex_hooks_mode",
        "description": "Choose how ModelWarden protects Codex tool calls: proxy (profile only, hooks off), hooks (the plugin's hooks check every tool call without proxying inference) or both. Enabling trusts the plugin's two hooks in the root config.toml using Codex's own hook list; proxy removes that trust. status reports without changing anything. Start a new Codex thread/process afterward.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "mode": {"type": "string", "enum": ["proxy", "hooks", "both", "status"]},
                "codex_bin": {"type": "string", "description": "Absolute path of the codex executable; default is the one on PATH."},
                "fail_open": {
                    "type": "boolean",
                    "default": False,
                    "description": "Let tool calls run when ModelWarden cannot be reached. Default: block them (fail-closed).",
                },
            },
            "required": ["mode"],
            "additionalProperties": False,
        },
        "_controller": "hooks_mode",
        "_mutating": True,
    },
)


def _public_tool(spec: Mapping[str, Any]) -> dict[str, Any]:
    result = {key: value for key, value in spec.items() if not key.startswith("_")}
    default_idempotent = not bool(spec.get("_destructive"))
    if spec.get("_management") and spec.get("_mutating"):
        # MCP annotations are static capability bounds. Every management
        # write is host-prompted and treated as non-idempotent because the
        # combined tool can be backed by a cache refresh, CAS transition, or
        # operator decision whose retry outcome is not inferable locally.
        default_idempotent = False
    result["annotations"] = {
        "readOnlyHint": not bool(spec.get("_mutating")),
        "destructiveHint": bool(spec.get("_destructive")),
        "idempotentHint": bool(spec.get("_idempotent", default_idempotent)),
        "openWorldHint": False,
    }
    return result


def _tool_error(failure: McpFailure) -> dict[str, Any]:
    error: dict[str, Any] = {"code": failure.code, "message": failure.message}
    for key, value in failure.details.items():
        safe_value = _safe_server_detail(value, key)
        if safe_value is not None:
            error[key] = safe_value
    return {"ok": False, "error": error}


# Stale-trust B0/B1m/B2 (plan codex-stale-trust.md §5): this server's own plugin root is the
# folder Codex runs it from; the watch reads the hooks state of the home the hook reads.
_HOOK_PLUGIN_ROOT = Path(__file__).resolve().parent.parent
_WRITE_LOCK = threading.Lock()
_CLOSING = False  # set under _WRITE_LOCK as main returns: no notice may start writing after it
HOOK_LINE_WATCH_STOPPED = modelwarden_codex.HookLine(
    "ModelWarden can't watch its hook checks in this Codex session any more (its watch stopped). Restart Codex.",
    "watch_stopped",
)
_HOOK_LINE_UNDONE = modelwarden_codex.HookLine(modelwarden_codex.HOOK_LINE_UNDONE, "undone")


class _HookWatch:
    """The session watch: B0 at initialize (local), then B0s and every 60 s B1m on a thread."""

    def __init__(self, plugin_root: Path, home: Path | None) -> None:
        self.plugin_root, self.home = plugin_root, home
        self.start = modelwarden_codex.hook_watch_facts(plugin_root, home)
        self.active = modelwarden_codex.hook_watch_on(self.start)
        self.lock = threading.Lock()
        self.stopped = threading.Event()
        self.thread: threading.Thread | None = None
        # B0 alone (no network): the local hint, as if the proxy served exactly these files.
        local = {"files": self.start.get("files"), "plugin_version": self.start.get("version")}
        state, line = modelwarden_codex.hook_watch_start(self.start, local)
        self.initial_line = line if state == "unconfirmed" else None
        self.state, self.line = ("unconfirmed", line) if self.initial_line else ("checking", None)
        # B3: this process's report identity (the proxy keeps only hashes) and the latest facts.
        self.identity = {"instance": secrets.token_hex(16), "secret": secrets.token_hex(32)}
        self.latest = self.start
        self.reporting = self.active and isinstance(self.start.get("base_url"), str)

    def snapshot(self) -> tuple[str, str | None]:
        with self.lock:
            return self.state, self.line

    def set(self, state: str, line: str | None, *, report: bool = True) -> None:
        with self.lock:
            changed = (state, line) != (self.state, self.line)
            self.state, self.line = state, line
        if changed and line:
            _notify("error" if state in ("off", "fail_open") else "warning", line)
        if changed and report:
            self.report("state")

    def report(self, kind: str) -> None:
        """B3: one report to the hook's checked proxy, on the watch thread (never the MCP loop), 2 s.
        A refused key, disabled reports or an older proxy (401/403/404) end reporting for the session;
        anything else waits for the next transition or heartbeat."""
        if not self.reporting:
            return
        state, line = self.snapshot()
        try:
            body = modelwarden_codex.hook_report_body(kind, self.identity, state, line, self.start, self.latest, self.home)
            status = modelwarden_codex.hook_report_send(
                self.start["base_url"], self.home, body, modelwarden_codex.HOOK_WATCH_SERVED_TIMEOUT_SECONDS
            )
        except Exception:
            return  # report-only: a reporter fault never turns the session's own line red
        if status in modelwarden_codex.HOOK_REPORT_STOP_STATUSES:
            self.reporting = False

    def check_start(self) -> None:
        served = modelwarden_codex.hook_watch_served(self.start, self.home)
        state, line = modelwarden_codex.hook_watch_start(self.start, served)
        self.set(state, line, report=False)
        if state != "inactive":
            self.report("state")  # the start verdict, even when it matches the local hint

    def check_once(self) -> None:
        """One B1m check. The watch keeps going after a raise: a notice goes out only when the line
        changes, and facts that match the start again after a raise read amber, never green."""
        now = modelwarden_codex.hook_watch_facts(self.plugin_root, self.home)
        self.latest = now
        change = modelwarden_codex.hook_watch_change(self.start, now)
        if change is not None:
            self.set(*change)
        elif self.snapshot()[0] in ("off", "fail_open"):
            self.set("unconfirmed", _HOOK_LINE_UNDONE)

    def run(self) -> None:
        try:
            self.check_start()
            if self.snapshot()[0] == "inactive":
                return
            checks = 0
            while not self.stopped.wait(modelwarden_codex.HOOK_WATCH_INTERVAL_SECONDS):
                self.check_once()
                checks += 1
                if checks % modelwarden_codex.HOOK_REPORT_HEARTBEAT_CHECKS == 0 and self.snapshot()[0] != "inactive":
                    self.report("heartbeat")
        except Exception:
            self.set("off", HOOK_LINE_WATCH_STOPPED)
        finally:
            if self.stopped.is_set():
                self.report("ended")  # a clean shutdown: _close_writes waits for it, bounded


_HOOK_WATCH: _HookWatch | None = None


def _notify(level: str, text: str) -> None:
    try:
        _write({"jsonrpc": "2.0", "method": "notifications/message", "params": {"level": level, "logger": SERVER_NAME, "data": text}}, notice=True)
    except (OSError, ValueError):
        pass


def _hook_watch_for_initialize() -> _HookWatch | None:
    global _HOOK_WATCH
    if _HOOK_WATCH is None:
        try:
            _HOOK_WATCH = _HookWatch(_HOOK_PLUGIN_ROOT, modelwarden_codex.hook_home(os.environ))
        except Exception:
            _HOOK_WATCH = None
    return _HOOK_WATCH


def _start_hook_watch() -> None:
    watch = _HOOK_WATCH
    if watch is None or not watch.active or watch.thread is not None:
        return
    watch.thread = threading.Thread(target=watch.run, name="modelwarden-hook-watch", daemon=True)
    watch.thread.start()


def _ensure_background_refresh() -> None:
    global _BACKGROUND_THREAD
    with _BACKGROUND_LOCK:
        if _BACKGROUND_THREAD is not None and _BACKGROUND_THREAD.is_alive():
            return
        thread = modelwarden_codex.start_background_refresh()
        if thread is not None:
            _BACKGROUND_THREAD = thread


def _controller_timeout(deadline: float) -> float:
    remaining = _remaining(deadline)
    if remaining < 0.1:
        raise McpFailure("timeout", "ModelWarden Codex control exceeded its time bound")
    return min(modelwarden_codex.DEFAULT_TIMEOUT_SECONDS, remaining)


def _controller_tool(action: str, arguments: Mapping[str, Any], *, deadline: float) -> dict[str, Any]:
    try:
        # A coordinator can finish after uninstall, or after an unexpected
        # filesystem/coordination failure. Re-check its actual thread state
        # for every controller request so a later status/select/refresh can
        # hand ownership back to a fresh coordinator.
        # R8-43: read-only status must not restart the credentialed background refresh writer.
        if action not in {"setup", "hooks_mode", "status"}:
            _ensure_background_refresh()
            _remaining(deadline)
        if action == "status":
            if arguments:
                raise McpFailure("invalid_arguments", "tool arguments are not supported")
            return modelwarden_codex.status(deadline=deadline)
        if action == "setup":
            if set(arguments) - {"model", "effort", "refresh_interval_seconds", "disable_auth"}:
                raise McpFailure("invalid_arguments", "tool arguments are not supported")
            model = arguments.get("model")
            effort = arguments.get("effort")
            interval = arguments.get(
                "refresh_interval_seconds",
                modelwarden_codex.DEFAULT_REFRESH_INTERVAL_SECONDS,
            )
            disable_auth = arguments.get("disable_auth", False)
            if not isinstance(model, str) or not isinstance(effort, str):
                raise McpFailure("invalid_arguments", "model and effort must be strings")
            if isinstance(interval, bool) or not isinstance(interval, int):
                raise McpFailure("invalid_arguments", "refresh interval must be an integer")
            if not isinstance(disable_auth, bool):
                raise McpFailure("invalid_arguments", "disable_auth must be a boolean")
            result = modelwarden_codex.setup(
                model=model,
                effort=effort,
                base_url=os.environ.get("MODELWARDEN_BASE_URL", DEFAULT_BASE_URL),
                refresh_interval_seconds=interval,
                timeout=_controller_timeout(deadline),
                disable_auth=disable_auth,
                deadline=deadline,
            )
            _ensure_background_refresh()
            return result
        if action == "select":
            if set(arguments) != {"model", "effort"}:
                raise McpFailure("invalid_arguments", "model and effort are required")
            model = arguments.get("model")
            effort = arguments.get("effort")
            if not isinstance(model, str) or not isinstance(effort, str):
                raise McpFailure("invalid_arguments", "model and effort must be strings")
            return modelwarden_codex.select(
                model=model,
                effort=effort,
                timeout=_controller_timeout(deadline),
                deadline=deadline,
            )
        if action == "refresh":
            if set(arguments) - {"force"}:
                raise McpFailure("invalid_arguments", "tool arguments are not supported")
            force = arguments.get("force", False)
            if not isinstance(force, bool):
                raise McpFailure("invalid_arguments", "force must be a boolean")
            return modelwarden_codex.refresh(
                force=force,
                timeout=_controller_timeout(deadline),
                deadline=deadline,
            )
        if action in {"activate", "deactivate"}:
            if arguments:
                raise McpFailure("invalid_arguments", "tool arguments are not supported")
            operation = modelwarden_codex.activate if action == "activate" else modelwarden_codex.deactivate
            return operation(deadline=deadline)
        if action == "uninstall":
            if arguments:
                raise McpFailure("invalid_arguments", "tool arguments are not supported")
            return modelwarden_codex.uninstall(deadline=deadline)
        if action == "hooks_mode":
            if set(arguments) - {"mode", "codex_bin", "fail_open"} or "mode" not in arguments:
                raise McpFailure("invalid_arguments", "mode is required; fail_open is optional")
            if "codex_bin" in arguments and arguments.get("codex_bin") is not None:
                # R7-6: refuse arbitrary caller-supplied executable paths from MCP tools/call.
                raise McpFailure("invalid_arguments", "codex_bin is not allowed in tool calls; configure MODELWARDEN_CODEX_BIN")
            mode = arguments.get("mode")
            fail_open = arguments.get("fail_open", False)
            if not isinstance(mode, str) or mode not in {"proxy", "hooks", "both", "status"}:
                raise McpFailure("invalid_arguments", "mode must be proxy, hooks, both or status")
            if not isinstance(fail_open, bool):
                raise McpFailure("invalid_arguments", "fail_open must be a boolean")
            return modelwarden_codex.hooks_mode(
                mode=mode,
                base_url=os.environ.get("MODELWARDEN_BASE_URL", DEFAULT_BASE_URL),
                codex_bin=None,
                fail_open=fail_open,
                timeout=_controller_timeout(deadline),
                deadline=deadline,
            )
        raise McpFailure("unknown_tool", "tool is not available")
    except modelwarden_codex.ControllerError as failure:
        raise McpFailure(failure.code, failure.message) from failure


def _platform_tool_specs() -> tuple[dict[str, Any], ...]:
    """The tools this platform serves. On native Windows only the hooks-mode
    tool (plan codex-hooks-windows.md, win32 allow-list): no other tool is
    exposed there until it has been tested on Windows."""
    if modelwarden_codex._on_windows():
        return tuple(spec for spec in TOOL_SPECS if spec["name"] in WINDOWS_TOOL_NAMES)
    return TOOL_SPECS


def _tool_refused_here(name: str) -> bool:
    """True while tool ``name`` refuses here with ``unsupported_platform`` (the win32 allow-list); the tests key
    their Windows skips on it."""
    return modelwarden_codex._on_windows() and name not in WINDOWS_TOOL_NAMES


def _call_tool(name: str, arguments: Any) -> dict[str, Any]:
    spec = next((candidate for candidate in TOOL_SPECS if candidate["name"] == name), None)
    if spec is None:
        raise McpFailure("unknown_tool", "tool is not available")
    if _tool_refused_here(name):
        raise McpFailure(
            "unsupported_platform",
            "this tool is not available on native Windows yet; only modelwarden_codex_hooks_mode runs there",
        )
    if not isinstance(arguments, dict):
        raise McpFailure("invalid_arguments", "tool arguments must be an object")
    deadline = time.monotonic() + _tool_deadline_seconds()
    controller_action = spec.get("_controller")
    if isinstance(controller_action, str):
        return _controller_tool(controller_action, arguments, deadline=deadline)
    settings = load_settings()
    management_action = spec.get("_management")
    if isinstance(management_action, str):
        return _management_tool(management_action, arguments, settings=settings, deadline=deadline)
    query: Mapping[str, Any] | None = None
    if spec.get("_limited"):
        query = {"limit": _limit(arguments)}
    elif arguments:
        raise McpFailure("invalid_arguments", "tool arguments are not supported")
    admin = bool(spec.get("_admin"))
    if "_paths" in spec:
        combined: dict[str, Any] = {}
        for path, schema in spec["_paths"]:
            response = _get(settings, path, deadline=deadline, admin=admin)
            combined[schema] = _project(schema, response.value)
        return {"ok": True, "data": _safe_result(combined, settings)}
    path = str(spec["_path"])
    response = _get(settings, path, deadline=deadline, admin=admin, client=path == "/v1/models", query=query)
    return {"ok": True, "data": _safe_result(_project(str(spec["_schema"]), response.value), settings)}


def _partial_page_note(value: Mapping[str, Any]) -> str:
    # Only the versioned audit page carries completeness today; any result that
    # does gets one plain sentence before the JSON, so a partial page cannot be
    # mistaken for a whole one.
    data = value.get("data")
    if not isinstance(data, Mapping) or data.get("complete") is not False:
        return ""
    reason = data.get("incomplete_reason") or "history_window_truncated"
    return f"partial page: rows before a truncated day window may be missing ({reason})"


def _text(value: Mapping[str, Any]) -> str:
    try:
        output = json.dumps(value, ensure_ascii=True, separators=(",", ":"))
    except (TypeError, ValueError):
        output = '{"ok":false,"error":{"code":"serialization_error","message":"result could not be serialized"}}'
    note = _partial_page_note(value)
    return f"{note}\n{output}" if note else output


def _tool_result(name: str, arguments: Any) -> dict[str, Any]:
    try:
        value = _call_tool(name, arguments)
    except McpFailure as failure:
        value = _tool_error(failure)
    except Exception:
        # Keep unexpected implementation details, paths and values out of
        # the protocol while still making failure visible to the caller.
        value = {"ok": False, "error": {"code": "internal_error", "message": "MCP tool execution failed"}}
    watch = _HOOK_WATCH
    if watch is not None:
        state, line = watch.snapshot()
        if line and state in ("unconfirmed", "off", "fail_open"):
            # B2: the session line rides every tool result while the checks aren't confirmed on.
            value = {**value, "hook_checks": {"state": state, "message": line}}
    return {
        "content": [{"type": "text", "text": _text(value)}],
        "structuredContent": value,
        "isError": not value.get("ok", False),
    }


def _response(request_id: Any, result: Any) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": request_id, "result": result}


def _error(request_id: Any, code: int, message: str, data: Mapping[str, Any] | None = None) -> dict[str, Any]:
    value: dict[str, Any] = {"code": code, "message": message}
    if data:
        value["data"] = dict(data)
    return {"jsonrpc": "2.0", "id": request_id, "error": value}


def _validate_json_tree(value: Any) -> None:
    stack: list[tuple[Any, int]] = [(value, 0)]
    nodes = 0
    while stack:
        current, depth = stack.pop()
        nodes += 1
        if nodes > MAX_JSON_NODES or depth > MAX_JSON_DEPTH:
            raise McpFailure("message_too_complex", "JSON-RPC message exceeds the structural bound")
        if isinstance(current, dict):
            stack.extend((child, depth + 1) for child in current.values())
        elif isinstance(current, list):
            stack.extend((child, depth + 1) for child in current)


def _reject_constant(_value: str) -> Any:
    raise ValueError("non-standard JSON number")


def _parse_input(raw_line: bytes) -> Any:
    if len(raw_line) > MAX_STDIN_MESSAGE_BYTES:
        raise McpFailure("message_too_large", "JSON-RPC message exceeds the byte bound")
    try:
        text = raw_line.decode("utf-8")
    except UnicodeDecodeError as error:
        raise McpFailure("malformed_json", "JSON-RPC message is not UTF-8") from error
    try:
        message = json.loads(text, parse_constant=_reject_constant)
    except (json.JSONDecodeError, RecursionError, ValueError) as error:
        raise McpFailure("malformed_json", "JSON-RPC message is malformed") from error
    _validate_json_tree(message)
    return message


def _valid_request_id(value: Any) -> bool:
    if value is None or isinstance(value, bool):
        return value is None
    if isinstance(value, str):
        return True
    if isinstance(value, int):
        return True
    return isinstance(value, float) and math.isfinite(value)


def _dispatch(message: Any) -> tuple[dict[str, Any] | None, bool]:
    if not isinstance(message, dict) or message.get("jsonrpc") != "2.0":
        return _error(None, -32600, "Invalid Request"), False
    if "id" in message and not _valid_request_id(message.get("id")):
        return _error(None, -32600, "Invalid Request", {"code": "invalid_request_id"}), False
    request_id = message.get("id")
    method = message.get("method")
    if not isinstance(method, str):
        return _error(request_id, -32600, "Invalid Request"), False
    is_notification = "id" not in message
    params = message.get("params", {})
    if params is None:
        params = {}
    if method in {"notifications/initialized", "notifications/cancelled", "notifications/progress", "notifications/message"}:
        return None, False
    if method == "exit":
        return None, True
    if method == "initialize":
        if not isinstance(params, dict):
            response = _error(request_id, -32602, "Invalid params")
        else:
            requested_version = params.get("protocolVersion")
            protocol_version = (
                requested_version
                if requested_version in SUPPORTED_PROTOCOL_VERSIONS
                else LATEST_PROTOCOL_VERSION
            )
            result: dict[str, Any] = {
                "protocolVersion": protocol_version,
                "capabilities": {
                    "tools": {"listChanged": False},
                    "resources": {"subscribe": False, "listChanged": False},
                },
                "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
            }
            watch = _hook_watch_for_initialize()
            if watch is not None:
                if watch.active:
                    # B1m/B2 notices go out as notifications/message, which needs the logging capability.
                    result["capabilities"]["logging"] = {}
                if watch.initial_line:
                    result["instructions"] = watch.initial_line
            response = _response(request_id, result)
        return (None if is_notification else response), False
    if method == "ping":
        response = _response(request_id, {})
        return (None if is_notification else response), False
    if method == "shutdown":
        response = _response(request_id, {})
        return (None if is_notification else response), True
    if method == "resources/list":
        response = (
            _response(request_id, {"resources": []})
            if isinstance(params, dict)
            else _error(request_id, -32602, "Invalid params")
        )
        return (None if is_notification else response), False
    if method == "resources/templates/list":
        response = (
            _response(request_id, {"resourceTemplates": []})
            if isinstance(params, dict)
            else _error(request_id, -32602, "Invalid params")
        )
        return (None if is_notification else response), False
    if method == "tools/list":
        if not isinstance(params, dict):
            response = _error(request_id, -32602, "Invalid params")
        else:
            response = _response(request_id, {"tools": [_public_tool(spec) for spec in _platform_tool_specs()]})
        return (None if is_notification else response), False
    if method == "tools/call":
        if not isinstance(params, dict) or not isinstance(params.get("name"), str):
            response = _error(request_id, -32602, "Invalid params")
        elif set(params) - {"name", "arguments", "_meta"}:
            response = _error(request_id, -32602, "Invalid params", {"code": "unsupported_tool_parameters"})
        elif "_meta" in params and not isinstance(params["_meta"], dict):
            response = _error(request_id, -32602, "Invalid params", {"code": "invalid_tool_metadata"})
        else:
            # Stock Codex attaches MCP request metadata (progress/turn/call
            # identity). It is already subject to the input size/tree limits;
            # it never supplies credentials, endpoint settings or tool arguments.
            name = params["name"]
            if not any(spec["name"] == name for spec in TOOL_SPECS):
                response = _error(request_id, -32602, "Unknown tool", {"code": "unknown_tool"})
            else:
                response = _response(request_id, _tool_result(name, params.get("arguments", {})))
        return (None if is_notification else response), False
    response = _error(request_id, -32601, "Method not found")
    return (None if is_notification else response), False


def _write(value: Mapping[str, Any], *, notice: bool = False) -> None:
    line = json.dumps(value, ensure_ascii=True, separators=(",", ":")) + "\n"
    with _WRITE_LOCK:  # the hook watch thread writes notifications too
        if notice and _CLOSING:
            return
        sys.stdout.write(line)
        sys.stdout.flush()


def _close_writes() -> None:
    """Before main returns: a daemon watch thread caught mid-write at interpreter shutdown would
    abort the process, so the last write finishes and no notice starts after this."""
    global _CLOSING
    with _WRITE_LOCK:
        _CLOSING = True
    if _HOOK_WATCH is not None:
        _HOOK_WATCH.stopped.set()
        thread = _HOOK_WATCH.thread
        if thread is not None and thread is not threading.current_thread():
            # Let the watch send `ended` (B3); bounded, since the report has a 2 s timeout.
            thread.join(modelwarden_codex.HOOK_WATCH_SERVED_TIMEOUT_SECONDS * 2 + 0.5)


def _parse_cli_harness(argv: list[str] | None) -> str | None:
    args = sys.argv[1:] if argv is None else argv
    index = 0
    chosen: str | None = None
    while index < len(args):
        token = args[index]
        if token == "--harness" and index + 1 < len(args):
            chosen = args[index + 1]
            index += 2
            continue
        if token.startswith("--harness="):
            chosen = token.split("=", 1)[1]
            index += 1
            continue
        index += 1
    return chosen


def main(argv: list[str] | None = None) -> int:
    global _CLI_HARNESS
    parsed_harness = _parse_cli_harness(argv)
    if parsed_harness is not None:
        _CLI_HARNESS = parsed_harness
    try:
        _ensure_background_refresh()
    except Exception:
        # The explicit status/refresh tools report configuration failures. A
        # background-start failure must not break otherwise usable MCP tools
        # or emit non-protocol output on stdout.
        pass
    stdin = sys.stdin.buffer
    while True:
        raw_line = stdin.readline(MAX_STDIN_MESSAGE_BYTES + 1)
        if not raw_line:
            break
        if len(raw_line) > MAX_STDIN_MESSAGE_BYTES:
            # If readline stopped at the byte cap rather than at a newline,
            # drain the remainder of this one oversized message without ever
            # retaining it. The next protocol response remains bounded.
            while not raw_line.endswith(b"\n"):
                raw_line = stdin.readline(MAX_STDIN_MESSAGE_BYTES + 1)
                if not raw_line:
                    break
            _write(_error(None, -32600, "Invalid Request", {"code": "message_too_large"}))
            continue
        try:
            if not raw_line.strip():
                continue
            message = _parse_input(raw_line)
        except McpFailure as failure:
            code = -32600 if failure.code in {"message_too_large", "message_too_complex"} else -32700
            _write(_error(None, code, "Invalid Request" if code == -32600 else "Parse error", {"code": failure.code}))
            continue
        try:
            response, should_exit = _dispatch(message)
        except Exception:
            response, should_exit = _error(message.get("id") if isinstance(message, dict) else None, -32603, "Internal error"), False
        if response is not None:
            _write(response)
            if isinstance(message, dict) and message.get("method") == "initialize":
                _start_hook_watch()  # after the initialize result: no notice may precede it
        if should_exit:
            break
    _close_writes()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
