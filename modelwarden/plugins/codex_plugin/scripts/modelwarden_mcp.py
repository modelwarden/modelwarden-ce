#!/usr/bin/env python3
"""ModelWarden diagnostics and narrow Codex-side controls for Codex MCP.

The server exposes a small fixed diagnostic surface plus explicit controls
that write only the plugin's managed Codex profile, catalog, selection, and
refresh state. Desktop/root activation and native restoration are separate
atomic actions. The inference credential is used only for the public model
catalog. This module uses only the Python standard library so it can run from
a plugin checkout without installing a package.

The process speaks newline-delimited JSON-RPC on stdin/stdout. Diagnostics
and credentials never go to stdout; protocol errors are represented as JSON
objects rather than printed text.
"""

from __future__ import annotations

import http.client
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
from urllib.parse import ParseResult, urlencode, urlsplit, urlunsplit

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
SERVER_VERSION = "0.4.24"
DEFAULT_BASE_URL = modelwarden_codex.DEFAULT_BASE_URL
MAX_RESPONSE_BYTES = 256 * 1024
MAX_RESULT_BYTES = 96 * 1024
MAX_STDIN_MESSAGE_BYTES = 128 * 1024
MAX_JSON_DEPTH = 32
MAX_JSON_NODES = 4096
TOOL_DEADLINE_SECONDS = 29.0
MAX_CREDENTIAL_BYTES = 16 * 1024
MAX_STRING_BYTES = 2048
MAX_DETAIL_STRING_BYTES = 256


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
    return Settings(
        base_url=_base_url(),
        client_api_key=client,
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
    if key in {"status", "retryable"}:
        if isinstance(value, (str, int, float, bool)) or value is None:
            if isinstance(value, str) and len(value.encode("utf-8")) > MAX_DETAIL_STRING_BYTES:
                return None
            return value
    return None


def _failure_from_http(status: int, value: Any) -> McpFailure:
    body = value if isinstance(value, dict) else {}
    error = body.get("error") if isinstance(body.get("error"), dict) else body
    raw_code = error.get("code") if isinstance(error, dict) else None
    code = raw_code if isinstance(raw_code, str) else ""
    status_codes = {
        401: "auth_required",
        403: "forbidden",
        404: "not_found",
        405: "method_not_allowed",
        409: "conflict",
    }
    if 400 <= status < 500 and re.fullmatch(r"[a-z][a-z0-9_]{0,63}", code):
        mapped = code
    else:
        mapped = status_codes.get(status, "http_error")
    details: dict[str, Any] = {"status": status}
    if isinstance(error, dict):
        for key, raw_value in error.items():
            if str(key) == "status":
                continue
            safe_value = _safe_server_detail(raw_value, str(key))
            if safe_value is not None:
                details[str(key)] = safe_value
    messages = {
        "auth_required": "ModelWarden rejected the configured client credential",
        "forbidden": "ModelWarden denied this request",
        "not_found": "ModelWarden resource was not found",
        "method_not_allowed": "ModelWarden endpoint does not support this method",
        "conflict": "ModelWarden rejected the request",
        "http_error": "ModelWarden returned an HTTP error",
    }
    return McpFailure(mapped, messages.get(mapped, "ModelWarden returned an HTTP error"), **details)


def _get(
    settings: Settings,
    path: str,
    *,
    deadline: float,
    client: bool = False,
    query: Mapping[str, Any] | None = None,
) -> HttpJson:
    parsed = settings.base_url
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    connection_timeout = min(settings.connect_timeout, _remaining(deadline))
    headers = {
        "Accept": "application/json",
        "Connection": "close",
        "User-Agent": "ModelWarden-Codex-MCP/0.1",
    }
    if client and settings.client_api_key:
        if parsed.scheme == "http" and not _is_loopback_host(parsed.hostname or ""):
            raise McpFailure("configuration_error", "refusing to send client credential over plaintext non-loopback HTTP")
        headers["Authorization"] = f"Bearer {_http_bearer('client inference credential', settings.client_api_key)}"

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
        connection.request("GET", _endpoint(parsed, path, query), headers=headers)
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
        if response.status < 200 or response.status >= 300:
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


def _require_dict(value: Any, name: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise McpFailure("schema_error", f"ModelWarden returned an invalid {name} object")
    return value


def _require_string(value: Mapping[str, Any], key: str, name: str) -> str:
    result = value.get(key)
    if not isinstance(result, str):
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


def _project_reasoning_level(level: Mapping[str, Any]) -> dict[str, str]:
    effort = _require_string(level, "effort", "reasoning level")
    description = _require_string(level, "description", "reasoning level")
    return {"effort": effort, "description": description}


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
    sanitized = _redact(value, secret_values=tuple(secret for secret in (settings.client_api_key,) if secret))
    try:
        encoded = json.dumps(sanitized, ensure_ascii=True, separators=(",", ":"))
    except (TypeError, ValueError) as error:
        raise McpFailure("schema_error", "ModelWarden response is not JSON-safe") from error
    if len(encoded.encode("utf-8")) > MAX_RESULT_BYTES:
        raise McpFailure("response_too_large", "ModelWarden response exceeds the MCP result bound")
    return sanitized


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


# Stale-trust B0/B1m/B2: this server's own plugin root is the folder Codex runs
# it from; the watch reads the hooks state of the home the hook reads.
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
    tool is exposed until the remaining tools are verified on Windows."""
    if modelwarden_codex._on_windows():
        return tuple(spec for spec in TOOL_SPECS if spec["name"] in WINDOWS_TOOL_NAMES)
    return TOOL_SPECS


def _tool_refused_here(name: str) -> bool:
    """True while tool ``name`` refuses here with ``unsupported_platform``."""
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
    if arguments:
        raise McpFailure("invalid_arguments", "tool arguments are not supported")
    settings = load_settings()
    path = str(spec["_path"])
    response = _get(settings, path, deadline=deadline, client=path == "/v1/models")
    return {"ok": True, "data": _safe_result(_project(str(spec["_schema"]), response.value), settings)}


def _text(value: Mapping[str, Any]) -> str:
    try:
        return json.dumps(value, ensure_ascii=True, separators=(",", ":"))
    except (TypeError, ValueError):
        return '{"ok":false,"error":{"code":"serialization_error","message":"result could not be serialized"}}'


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


def main(argv: list[str] | None = None) -> int:
    _ = argv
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
