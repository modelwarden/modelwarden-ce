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
import io
import json
import math
import os
import re
import socket
import ssl
import sys
import threading
import time
from dataclasses import dataclass
from typing import Any, Mapping
from urllib.parse import ParseResult, urlencode, urlsplit, urlunsplit
import modelwarden_codex
LATEST_PROTOCOL_VERSION = '2025-11-25'
SUPPORTED_PROTOCOL_VERSIONS = (LATEST_PROTOCOL_VERSION, '2025-06-18', '2025-03-26', '2024-11-05', '2024-10-07')
SERVER_NAME = 'modelwarden-codex'
SERVER_VERSION = '0.4.22'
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
MAX_SERVER_DETAIL_BYTES = 256
SENSITIVE_EXACT_KEYS = {'api_key', 'apikey', 'authorization', 'bearer', 'client_secret', 'credential', 'credentials', 'credential_value', 'password', 'private_key', 'refresh_token', 'access_token', 'secret', 'token', 'token_value'}
SENSITIVE_KEY_SUFFIXES = ('_api_key', '_password', '_secret', '_token')
SAFE_TOKEN_METRIC_KEYS = {'token_generation', 'token_count', 'input_tokens', 'output_tokens', 'cached_tokens', 'reasoning_tokens', 'cache_creation_input_tokens', 'cache_read_input_tokens'}
_BACKGROUND_LOCK = threading.Lock()
_BACKGROUND_THREAD: threading.Thread | None = None
SENSITIVE_TEXT = re.compile('(?i)(\\b(?:api[_ -]?key|authorization|credential|password|secret|token)\\b\\s*[:=]\\s*)([^\\s,;]+)')
BEARER_TEXT = re.compile('(?i)(\\bbearer\\s+)([^\\s,;]+)')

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
    path_text = os.environ.get(env_name, '')
    if not path_text:
        return None
    if any((ord(char) < 32 for char in path_text)):
        raise McpFailure('configuration_error', f'{name} file reference is invalid')
    try:
        with open(path_text, 'rb') as handle:
            raw = handle.read(MAX_CREDENTIAL_BYTES + 1)
    except OSError as error:
        raise McpFailure('configuration_error', f'{name} file could not be read') from error
    if len(raw) > MAX_CREDENTIAL_BYTES:
        raise McpFailure('configuration_error', f'{name} file is too large')
    try:
        value = raw.decode('utf-8')
    except UnicodeDecodeError as error:
        raise McpFailure('configuration_error', f'{name} file is not UTF-8') from error
    value = value.strip()
    if not value:
        raise McpFailure('configuration_error', f'{name} is empty')
    return value

def _credential(name: str, env_name: str, file_env_name: str) -> str | None:
    direct = os.environ.get(env_name)
    from_file = _read_secret_file(name, file_env_name)
    if direct and from_file:
        raise McpFailure('configuration_error', f'{name} has two configured sources')
    value = direct or from_file
    if value:
        try:
            encoded = value.encode('ascii')
        except UnicodeEncodeError as error:
            raise McpFailure('configuration_error', f'{name} is not valid for an HTTP bearer header') from error
        if len(encoded) > MAX_CREDENTIAL_BYTES or any((byte <= 32 or byte == 127 for byte in encoded)):
            raise McpFailure('configuration_error', f'{name} is invalid for an HTTP bearer header')
    return value

def _http_bearer(name: str, value: str | None) -> str:
    if not value:
        raise McpFailure('configuration_error', f'{name} is not configured')
    try:
        encoded = value.encode('ascii')
    except UnicodeEncodeError as error:
        raise McpFailure('configuration_error', f'{name} is not valid for an HTTP bearer header') from error
    if len(encoded) > MAX_CREDENTIAL_BYTES or any((byte <= 32 or byte == 127 for byte in encoded)):
        raise McpFailure('configuration_error', f'{name} is invalid for an HTTP bearer header')
    return value

def _timeout(env_name: str, default: float) -> float:
    raw = os.environ.get(env_name)
    if raw is None or not raw.strip():
        return default
    try:
        value = float(raw)
    except ValueError as error:
        raise McpFailure('configuration_error', f'{env_name} is invalid') from error
    if not math.isfinite(value) or value <= 0 or value > 30:
        raise McpFailure('configuration_error', f'{env_name} is outside the allowed range')
    return value

def _tool_deadline_seconds() -> float:
    raw = os.environ.get('MODELWARDEN_MCP_TOOL_DEADLINE_SECONDS')
    if raw is None or not raw.strip():
        return TOOL_DEADLINE_SECONDS
    try:
        value = float(raw)
    except ValueError as error:
        raise McpFailure('configuration_error', 'MODELWARDEN_MCP_TOOL_DEADLINE_SECONDS is invalid') from error
    if not math.isfinite(value) or value <= 0 or value > TOOL_DEADLINE_SECONDS:
        raise McpFailure('configuration_error', 'MODELWARDEN_MCP_TOOL_DEADLINE_SECONDS is outside the allowed range')
    return value

def _base_url() -> ParseResult:
    raw = os.environ.get('MODELWARDEN_BASE_URL', DEFAULT_BASE_URL).strip()
    if not raw or any((ord(char) < 32 for char in raw)):
        raise McpFailure('configuration_error', 'MODELWARDEN_BASE_URL is invalid')
    parsed = urlsplit(raw)
    try:
        hostname = parsed.hostname
        parsed.port
    except ValueError as error:
        raise McpFailure('configuration_error', 'MODELWARDEN_BASE_URL has an invalid host or port') from error
    if parsed.scheme not in {'http', 'https'} or not hostname:
        raise McpFailure('configuration_error', 'MODELWARDEN_BASE_URL must be an HTTP URL')
    if parsed.username is not None or parsed.password is not None:
        raise McpFailure('configuration_error', 'MODELWARDEN_BASE_URL must not contain userinfo')
    if parsed.query or parsed.fragment:
        raise McpFailure('configuration_error', 'MODELWARDEN_BASE_URL must not contain query data')
    return parsed

def load_settings() -> Settings:
    client = _credential('client inference credential', 'MODELWARDEN_CLIENT_API_KEY', 'MODELWARDEN_CLIENT_API_KEY_FILE')
    admin = _credential('administrator bearer', 'MODELWARDEN_ADMIN_BEARER', 'MODELWARDEN_ADMIN_BEARER_FILE')
    if client and admin and (client == admin):
        raise McpFailure('configuration_error', 'client inference and administrator credentials must be distinct')
    return Settings(base_url=_base_url(), client_api_key=client, admin_bearer=admin, connect_timeout=_timeout('MODELWARDEN_MCP_CONNECT_TIMEOUT_SECONDS', 3.0), request_timeout=_timeout('MODELWARDEN_MCP_REQUEST_TIMEOUT_SECONDS', 10.0))

def _base_path(parsed: ParseResult) -> str:
    return parsed.path.rstrip('/')

def _endpoint(parsed: ParseResult, path: str, query: Mapping[str, Any] | None=None) -> str:
    target = f'{_base_path(parsed)}{path}'
    if query:
        target = f'{target}?{urlencode(query)}'
    return target

def _remaining(deadline: float) -> float:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise McpFailure('timeout', 'ModelWarden did not respond within the MCP bound')
    return remaining

class _DeadlineReader(io.RawIOBase):
    """Apply the remaining budget to every underlying socket read.

    HTTPResponse can detach a Connection: close socket from HTTPConnection.
    Keeping the response's own reader under the deadline also covers status
    and header lines, which a peer can otherwise drip indefinitely.
    """

    def __init__(self, sock: socket.socket, deadline: float, timeout: float) -> None:
        self._socket = sock
        self._reader = sock.makefile('rb', buffering=0)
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
        if mode != 'rb':
            raise ValueError('HTTP response reader must be binary')
        return io.BufferedReader(_DeadlineReader(self._socket, self._deadline, self._timeout))

def _set_socket_deadline(connection: http.client.HTTPConnection | http.client.HTTPSConnection, deadline: float, preferred: float) -> None:
    remaining = _remaining(deadline)
    if connection.sock is not None:
        connection.sock.settimeout(min(preferred, remaining))

def _read_bounded(response: http.client.HTTPResponse, connection: http.client.HTTPConnection | http.client.HTTPSConnection, deadline: float, preferred_timeout: float) -> bytes:
    content_length = response.getheader('Content-Length')
    if content_length:
        try:
            length = int(content_length)
            if length < 0:
                raise McpFailure('schema_error', 'ModelWarden response has an invalid length')
            if length > MAX_RESPONSE_BYTES:
                raise McpFailure('response_too_large', 'ModelWarden response exceeds the MCP bound')
        except ValueError as error:
            raise McpFailure('schema_error', 'ModelWarden response has an invalid length') from error
    chunks: list[bytes] = []
    total = 0
    while True:
        _remaining(deadline)
        _set_socket_deadline(connection, deadline, preferred_timeout)
        chunk_size = min(32 * 1024, MAX_RESPONSE_BYTES - total + 1)
        reader = getattr(response, 'read1', None)
        chunk = reader(chunk_size) if callable(reader) else response.read(chunk_size)
        if not chunk:
            break
        chunks.append(chunk)
        total += len(chunk)
        if total > MAX_RESPONSE_BYTES:
            raise McpFailure('response_too_large', 'ModelWarden response exceeds the MCP bound')
    return b''.join(chunks)

def _safe_server_detail(value: Any, key: str) -> Any:
    """Keep only bounded, non-secret fields from a structured API error."""
    if key in {'status', 'current_revision', 'current_provider_revision', 'action_id', 'operation', 'enforcement_reason', 'entitlement', 'persistence', 'runtime', 'changed', 'retryable', 'expires_at'}:
        if isinstance(value, (str, int, float, bool)) or value is None:
            if isinstance(value, str) and len(value.encode('utf-8')) > MAX_SERVER_DETAIL_BYTES:
                return None
            return value
        if key == 'entitlement' and isinstance(value, dict):
            result: dict[str, Any] = {}
            for child in ('feature', 'state', 'tier', 'purchase_type', 'enforcement_reason'):
                child_value = value.get(child)
                if isinstance(child_value, str) and len(child_value.encode('utf-8')) <= MAX_SERVER_DETAIL_BYTES:
                    result[child] = child_value
                elif child_value is None:
                    result[child] = None
            return result
    return None

def _failure_from_http(status: int, value: Any) -> McpFailure:
    body = value if isinstance(value, dict) else {}
    error = body.get('error') if isinstance(body.get('error'), dict) else body
    raw_code = error.get('code') if isinstance(error, dict) else None
    code = raw_code if isinstance(raw_code, str) else ''
    if not code and body.get('status') in {'operator_session_required', 'bearer_refused', 'step_up_required'}:
        code = body['status']
    status_codes = {401: 'auth_required', 403: 'forbidden', 404: 'not_found', 405: 'method_not_allowed', 409: 'conflict', 428: 'revision_required', 402: 'license_required'}
    known = {'stale_revision': 'stale_revision', 'stale_confirmation': 'stale_confirmation', 'license_required': 'license_required', 'write_failed': 'write_failed', 'prepare_failed': 'prepare_failed', 'apply_failed': 'apply_failed', 'apply_unknown': 'apply_unknown', 'revision_required': 'revision_required', 'operator_session_required': 'operator_session_required', 'bearer_refused': 'password_reentry_required', 'step_up_required': 'password_reentry_required', 'update_required': 'update_required'}
    if code in known:
        mapped = known[code]
    elif 400 <= status < 500 and re.fullmatch('[a-z][a-z0-9_]{0,63}', code):
        mapped = code
    else:
        mapped = status_codes.get(status, 'http_error')
    details: dict[str, Any] = {'status': status}
    if isinstance(error, dict):
        for key, raw_value in error.items():
            if str(key) == 'status':
                continue
            safe_value = _safe_server_detail(raw_value, str(key))
            if safe_value is not None:
                details[str(key)] = safe_value
    messages = {'auth_required': 'ModelWarden rejected the configured administrator authority', 'forbidden': 'ModelWarden denied this administrator operation', 'operator_session_required': 'This needs a person signed in to the password-protected ModelWarden dashboard; an API token, including this tool, cannot do it. Ask the operator to do it on the dashboard', 'password_reentry_required': 'The owner requires the dashboard password for this action; an API token, including this tool, cannot do it. Ask the owner to do it on the dashboard', 'license_required': 'ModelWarden entitlement does not permit this operation', 'update_required': 'ModelWarden must be updated to keep running; install the current version', 'revision_required': 'ModelWarden requires a current configuration revision', 'stale_revision': 'ModelWarden configuration changed; refresh and preview again', 'stale_confirmation': 'ModelWarden confirmation is stale or expired; preview again', 'not_found': 'ModelWarden resource was not found', 'method_not_allowed': 'ModelWarden management API does not support this operation', 'write_failed': 'ModelWarden did not persist this operation', 'prepare_failed': 'ModelWarden could not prepare this operation', 'apply_failed': 'ModelWarden could not apply this operation', 'apply_unknown': 'ModelWarden operation outcome is unknown; query the action receipt', 'conflict': 'ModelWarden rejected the management operation', 'http_error': 'ModelWarden returned an HTTP error'}
    return McpFailure(mapped, messages.get(mapped, 'ModelWarden rejected the management operation'), **details)

def _request(settings: Settings, method: str, path: str, *, deadline: float, admin: bool=False, client: bool=False, query: Mapping[str, Any] | None=None) -> HttpJson:
    if admin and client:
        raise McpFailure('configuration_error', 'administrator and inference authorities cannot be combined')
    parsed = settings.base_url
    port = parsed.port or (443 if parsed.scheme == 'https' else 80)
    connection_timeout = min(settings.connect_timeout, _remaining(deadline))
    headers = {'Accept': 'application/json', 'Connection': 'close', 'User-Agent': 'ModelWarden-Codex-MCP/0.1'}
    if admin:
        if not settings.admin_bearer:
            raise McpFailure('auth_required', 'administrator authority is not configured')
        headers['Authorization'] = f"Bearer {_http_bearer('administrator bearer', settings.admin_bearer)}"
    elif client and settings.client_api_key:
        headers['Authorization'] = f"Bearer {_http_bearer('client inference credential', settings.client_api_key)}"
    connection: http.client.HTTPConnection | http.client.HTTPSConnection
    if parsed.scheme == 'https':
        connection = http.client.HTTPSConnection(parsed.hostname, port, timeout=connection_timeout, context=ssl.create_default_context())
    else:
        connection = http.client.HTTPConnection(parsed.hostname, port, timeout=connection_timeout)

    def response_factory(sock: socket.socket, *args: Any, **kwargs: Any) -> http.client.HTTPResponse:
        return http.client.HTTPResponse(_DeadlineResponseSocket(sock, deadline, settings.request_timeout), *args, **kwargs)
    connection.response_class = response_factory
    try:
        connection.request(method, _endpoint(parsed, path, query), headers=headers)
        _set_socket_deadline(connection, deadline, settings.request_timeout)
        response = connection.getresponse()
        _set_socket_deadline(connection, deadline, settings.request_timeout)
        if 300 <= response.status < 400:
            raise McpFailure('redirect_rejected', 'ModelWarden returned a redirect')
        body_bytes = _read_bounded(response, connection, deadline, settings.request_timeout)
        try:
            value = json.loads(body_bytes.decode('utf-8'))
        except (UnicodeDecodeError, json.JSONDecodeError) as error:
            raise McpFailure('schema_error', 'ModelWarden returned malformed JSON') from error
        if response.status in {401, 402, 403, 404, 405, 409, 428} or response.status < 200 or response.status >= 300:
            raise _failure_from_http(response.status, value)
        return HttpJson(response.status, path, value)
    except McpFailure:
        raise
    except (TimeoutError, socket.timeout) as error:
        raise McpFailure('timeout', 'ModelWarden did not respond within the MCP bound') from error
    except (UnicodeEncodeError, ValueError) as error:
        raise McpFailure('configuration_error', 'configured authority is invalid for an HTTP request') from error
    except (ConnectionError, OSError, http.client.HTTPException) as error:
        raise McpFailure('unavailable', 'ModelWarden endpoint is unavailable') from error
    finally:
        connection.close()

def _get(settings: Settings, path: str, *, deadline: float, admin: bool=False, client: bool=False, query: Mapping[str, Any] | None=None) -> HttpJson:
    return _request(settings, 'GET', path, deadline=deadline, admin=admin, client=client, query=query)

def _require_dict(value: Any, name: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise McpFailure('schema_error', f'ModelWarden returned an invalid {name} object')
    return value

def _require_string(value: Mapping[str, Any], key: str, name: str) -> str:
    result = value.get(key)
    if not isinstance(result, str):
        raise McpFailure('schema_error', f'ModelWarden returned an invalid {name} field')
    return result

def _require_int(value: Mapping[str, Any], key: str, name: str) -> int:
    result = value.get(key)
    if isinstance(result, bool) or not isinstance(result, int):
        raise McpFailure('schema_error', f'ModelWarden returned an invalid {name} field')
    return result

def _expect(name: str, value: Any) -> None:
    if name == 'health':
        _require_string(_require_dict(value, name), 'status', name)
        return
    if name == 'models':
        body = _require_dict(value, name)
        data = body.get('data')
        codex_models = body.get('models')
        if not isinstance(data, list) or not isinstance(codex_models, list):
            raise McpFailure('schema_error', 'ModelWarden returned an invalid models response')
        if 'object' in body and (not isinstance(body['object'], str)):
            raise McpFailure('schema_error', 'ModelWarden returned an invalid models object field')
        for item in data:
            model = _require_dict(item, 'model')
            _require_string(model, 'id', 'model id')
            if 'object' in model and (not isinstance(model['object'], str)):
                raise McpFailure('schema_error', 'ModelWarden returned an invalid model object field')
        for item in codex_models:
            model = _require_dict(item, 'Codex model')
            _require_string(model, 'slug', 'Codex model slug')
        return
    if name == 'providers':
        body = _require_dict(value, name)
        routes = body.get('routes')
        unassigned = body.get('unassigned', [])
        if not isinstance(routes, list) or not isinstance(unassigned, list):
            raise McpFailure('schema_error', 'ModelWarden returned an invalid providers response')
        for route in routes:
            route_value = _require_dict(route, 'provider route')
            _require_string(route_value, 'model', 'provider route model')
            providers = route_value.get('providers')
            if not isinstance(providers, list):
                raise McpFailure('schema_error', 'ModelWarden returned an invalid provider list')
            for provider in providers:
                provider_value = _require_dict(provider, 'provider')
                _require_string(provider_value, 'name', 'provider name')
                _require_string(provider_value, 'status', 'provider status')
                auth = _require_dict(provider_value.get('auth'), 'provider auth')
                _require_string(auth, 'status', 'provider auth status')
        for provider in unassigned:
            provider_value = _require_dict(provider, 'provider')
            _require_string(provider_value, 'name', 'provider name')
            _require_string(provider_value, 'status', 'provider status')
            auth = _require_dict(provider_value.get('auth'), 'provider auth')
            _require_string(auth, 'status', 'provider auth status')
        return
    if name == 'provider_health':
        if not isinstance(value, list):
            raise McpFailure('schema_error', 'ModelWarden returned an invalid provider health response')
        for entry in value:
            health = _require_dict(entry, 'provider health')
            for key in ('name', 'provider_revision', 'model', 'status'):
                _require_string(health, key, 'provider health')
            if not isinstance(health.get('identity'), dict):
                raise McpFailure('schema_error', 'ModelWarden returned an invalid provider health identity')
            identity = health['identity']
            kind = _require_string(identity, 'kind', 'provider health identity')
            if kind == 'catalog':
                _require_string(identity, 'provider_ref', 'provider health identity')
            elif kind == 'inline':
                _require_string(identity, 'route_name', 'provider health identity')
                _require_int(identity, 'index', 'provider health identity index')
            else:
                raise McpFailure('schema_error', 'ModelWarden returned an unknown provider health identity')
            if 'format' in health and (not isinstance(health['format'], str)):
                raise McpFailure('schema_error', 'ModelWarden returned an invalid provider health format')
            if 'auth_style' in health and (not isinstance(health['auth_style'], str)):
                raise McpFailure('schema_error', 'ModelWarden returned an invalid provider health auth style')
            _require_int(health, 'latency_ms', 'provider health latency')
            _require_int(health, 'generation', 'provider health generation')
            if not isinstance(health.get('stale'), bool):
                raise McpFailure('schema_error', 'ModelWarden returned an invalid provider health stale flag')
            for key in ('checked_at',):
                if key in health and health[key] is not None and (isinstance(health[key], bool) or not isinstance(health[key], int)):
                    raise McpFailure('schema_error', 'ModelWarden returned an invalid provider health timestamp')
            if 'auth_status' in health and health['auth_status'] is not None and (not isinstance(health['auth_status'], str)):
                raise McpFailure('schema_error', 'ModelWarden returned an invalid provider health auth status')
        return
    if name == 'audit':
        body = _require_dict(value, name)
        events = body.get('events')
        if not isinstance(events, list):
            raise McpFailure('schema_error', 'ModelWarden returned an invalid audit response')
        _require_int(body, 'count', name)
        _require_int(body, 'limit', name)
        for event in events:
            record = _require_dict(event, 'audit event')
            for key in ('timestamp', 'event_id', 'session_id', 'tool_name', 'final_action', 'risk_level'):
                _require_string(record, key, 'audit event')
            _require_int(record, 'latency_ms', 'audit event latency')
        return
    if name == 'errors':
        body = _require_dict(value, name)
        groups = body.get('groups')
        if not isinstance(groups, list):
            raise McpFailure('schema_error', 'ModelWarden returned an invalid errors response')
        _require_int(body, 'total', name)
        for group in groups:
            record = _require_dict(group, 'error group')
            for key in ('id', 'category', 'severity'):
                _require_string(record, key, 'error group')
            _require_int(record, 'count', 'error group count')
        return
    raise McpFailure('schema_error', 'ModelWarden returned an unknown response shape')

def _project_model_item(item: Mapping[str, Any]) -> dict[str, Any]:
    allowed = ('id', 'object', 'created', 'owned_by', 'name', 'context', 'input', 'output', 'reasoning')
    result = {key: item[key] for key in allowed if key in item}
    for key in ('id', 'object', 'owned_by', 'name'):
        if key in result and (not isinstance(result[key], str)):
            raise McpFailure('schema_error', 'ModelWarden returned an invalid model metadata field')
    for key in ('created', 'context', 'input', 'output'):
        if key in result and (isinstance(result[key], bool) or not isinstance(result[key], int)):
            raise McpFailure('schema_error', 'ModelWarden returned an invalid model limit field')
    if 'reasoning' in result and (not isinstance(result['reasoning'], bool)):
        raise McpFailure('schema_error', 'ModelWarden returned an invalid model reasoning field')
    return result

def _project_codex_model(item: Mapping[str, Any]) -> dict[str, Any]:
    allowed = ('slug', 'display_name', 'default_reasoning_level', 'supported_reasoning_levels', 'supports_reasoning_summaries', 'supports_reasoning_summary_parameter', 'default_reasoning_summary', 'support_verbosity', 'default_verbosity', 'supports_parallel_tool_calls', 'supports_image_detail_original', 'context_window', 'max_context_window', 'supports_search_tool', 'input_modalities', 'multi_agent_version')
    result = {key: item[key] for key in allowed if key in item}
    for key in ('slug', 'display_name', 'default_reasoning_level', 'default_reasoning_summary', 'default_verbosity', 'multi_agent_version'):
        if key in result and result[key] is not None and (not isinstance(result[key], str)):
            raise McpFailure('schema_error', 'ModelWarden returned an invalid Codex model field')
    for key in ('supports_reasoning_summaries', 'supports_reasoning_summary_parameter', 'support_verbosity', 'supports_parallel_tool_calls', 'supports_image_detail_original', 'supports_search_tool'):
        if key in result and (not isinstance(result[key], bool)):
            raise McpFailure('schema_error', 'ModelWarden returned an invalid Codex capability field')
    for key in ('context_window', 'max_context_window'):
        if key in result and result[key] is not None and (isinstance(result[key], bool) or not isinstance(result[key], int)):
            raise McpFailure('schema_error', 'ModelWarden returned an invalid Codex context field')
    if 'supported_reasoning_levels' in result:
        levels = result['supported_reasoning_levels']
        if not isinstance(levels, list):
            raise McpFailure('schema_error', 'ModelWarden returned invalid reasoning levels')
        result['supported_reasoning_levels'] = [_project_reasoning_level(_require_dict(level, 'reasoning level')) for level in levels]
    if 'input_modalities' in result:
        if not isinstance(result['input_modalities'], list) or not all((isinstance(value, str) for value in result['input_modalities'])):
            raise McpFailure('schema_error', 'ModelWarden returned invalid input modalities')
    return result

def _project_reasoning_level(level: Mapping[str, Any]) -> dict[str, str]:
    effort = _require_string(level, 'effort', 'reasoning level')
    description = _require_string(level, 'description', 'reasoning level')
    return {'effort': effort, 'description': description}

def _project_provider(provider: Mapping[str, Any]) -> dict[str, Any]:
    result = {key: provider[key] for key in ('name', 'format', 'priority', 'status', 'chatgpt_subscription_mode') if key in provider}
    if 'format' in result and (not isinstance(result['format'], str)):
        raise McpFailure('schema_error', 'ModelWarden returned an invalid provider format')
    if 'priority' in result and (isinstance(result['priority'], bool) or not isinstance(result['priority'], int)):
        raise McpFailure('schema_error', 'ModelWarden returned an invalid provider priority')
    if 'chatgpt_subscription_mode' in result and (not isinstance(result['chatgpt_subscription_mode'], bool)):
        raise McpFailure('schema_error', 'ModelWarden returned an invalid provider subscription flag')
    auth = _require_dict(provider.get('auth'), 'provider auth')
    safe_auth = {key: auth[key] for key in ('type', 'status', 'expires_at', 'refreshed_at', 'account_is_fedramp', 'can_refresh', 'is_chatgpt_subscription') if key in auth}
    for key in ('type', 'status'):
        if key in safe_auth and (not isinstance(safe_auth[key], str)):
            raise McpFailure('schema_error', 'ModelWarden returned an invalid provider auth field')
    for key in ('expires_at', 'refreshed_at'):
        if key in safe_auth and safe_auth[key] is not None and (isinstance(safe_auth[key], bool) or not isinstance(safe_auth[key], int)):
            raise McpFailure('schema_error', 'ModelWarden returned an invalid provider auth timestamp')
    for key in ('account_is_fedramp', 'can_refresh', 'is_chatgpt_subscription'):
        if key in safe_auth and (not isinstance(safe_auth[key], bool)):
            raise McpFailure('schema_error', 'ModelWarden returned an invalid provider auth flag')
    result['auth'] = safe_auth
    return result

def _project_providers(value: Mapping[str, Any]) -> dict[str, Any]:
    routes = []
    for route in value['routes']:
        route_value = _require_dict(route, 'provider route')
        routes.append({'model': route_value['model'], 'providers': [_project_provider(_require_dict(item, 'provider')) for item in route_value['providers']]})
    unassigned = [_project_provider(_require_dict(item, 'provider')) for item in value.get('unassigned', [])]
    cache = _require_dict(value.get('cache', {}), 'provider cache')
    safe_cache = {key: cache[key] for key in ('provider_ttl_sec', 'route_ttl_sec') if key in cache}
    for key in safe_cache:
        if isinstance(safe_cache[key], bool) or not isinstance(safe_cache[key], int):
            raise McpFailure('schema_error', 'ModelWarden returned an invalid provider cache metric')
    return {'routes': routes, 'unassigned': unassigned, 'cache': safe_cache}

def _project_provider_health(value: list[Any]) -> list[dict[str, Any]]:
    result = []
    for item in value:
        health = _require_dict(item, 'provider health')
        identity = _require_dict(health.get('identity'), 'provider health identity')
        kind = _require_string(identity, 'kind', 'provider health identity')
        if kind == 'catalog':
            safe_identity = {'kind': kind, 'provider_ref': _require_string(identity, 'provider_ref', 'provider health identity')}
        elif kind == 'inline':
            safe_identity = {'kind': kind, 'route_name': _require_string(identity, 'route_name', 'provider health identity'), 'index': _require_int(identity, 'index', 'provider health identity index')}
        else:
            raise McpFailure('schema_error', 'ModelWarden returned an unknown provider health identity')
        safe = {key: health[key] for key in ('provider_revision', 'name', 'format', 'auth_style', 'model', 'status', 'latency_ms', 'checked_at', 'stale', 'auth_status', 'generation') if key in health}
        safe['identity'] = safe_identity
        result.append(safe)
    return result
AUDIT_SAFE_KEYS = ('allocation_id', 'allocation_observation_status', 'timestamp', 'event_id', 'session_id', 'call_id', 'provider', 'model', 'tool_name', 'args_hash', 'heuristic_result', 'judge_result', 'chain_result', 'final_action', 'risk_level', 'latency_ms', 'wire_format', 'upstream_provider_name', 'upstream_model', 'route_model', 'judge_provider_name', 'judge_model', 'judge_attempt_count', 'judge_latency_ms', 'judge_timeout_ms', 'judge_provider_count', 'decision_source', 'judge_verdict_source', 'cache_creation_input_tokens', 'cache_read_input_tokens', 'dlp_verdict', 'dlp_categories', 'dlp_action')
AUDIT_STRING_KEYS = {'allocation_id', 'allocation_observation_status', 'timestamp', 'event_id', 'session_id', 'call_id', 'provider', 'model', 'tool_name', 'heuristic_result', 'judge_result', 'chain_result', 'final_action', 'risk_level', 'wire_format', 'upstream_provider_name', 'upstream_model', 'route_model', 'judge_provider_name', 'judge_model', 'decision_source', 'judge_verdict_source', 'dlp_verdict', 'dlp_action'}
AUDIT_INT_KEYS = {'args_hash', 'latency_ms', 'judge_attempt_count', 'judge_latency_ms', 'judge_timeout_ms', 'judge_provider_count', 'cache_creation_input_tokens', 'cache_read_input_tokens'}
AUDIT_INCOMPLETE_REASONS = frozenset({'history_window_truncated'})

def _project_audit(value: Mapping[str, Any]) -> dict[str, Any]:
    events = []
    for event in value['events']:
        record = _require_dict(event, 'audit event')
        for key in AUDIT_STRING_KEYS:
            if key in record and (not isinstance(record[key], str)):
                raise McpFailure('schema_error', 'ModelWarden returned an invalid audit status field')
        for key in AUDIT_INT_KEYS:
            if key in record and (isinstance(record[key], bool) or not isinstance(record[key], int)):
                raise McpFailure('schema_error', 'ModelWarden returned an invalid audit metric')
        if 'dlp_categories' in record and (not isinstance(record['dlp_categories'], list) or not all((isinstance(item, str) for item in record['dlp_categories']))):
            raise McpFailure('schema_error', 'ModelWarden returned invalid audit DLP categories')
        events.append({key: record[key] for key in AUDIT_SAFE_KEYS if key in record})
    projected = {'events': events, 'count': value['count'], 'limit': value['limit']}
    if 'complete' in value:
        if not isinstance(value['complete'], bool):
            raise McpFailure('schema_error', 'ModelWarden returned an invalid audit completeness flag')
        projected['complete'] = value['complete']
    if 'incomplete_reason' in value:
        reason = value['incomplete_reason']
        if not isinstance(reason, str) or reason not in AUDIT_INCOMPLETE_REASONS:
            raise McpFailure('schema_error', 'ModelWarden returned an unknown audit incompleteness reason')
        projected['incomplete_reason'] = reason
    return projected

def _project_errors(value: Mapping[str, Any]) -> dict[str, Any]:
    groups = []
    for group in value['groups']:
        record = _require_dict(group, 'error group')
        for key in ('first_seen_ms', 'last_seen_ms', 'timestamp_ms'):
            if key in record and (isinstance(record[key], bool) or not isinstance(record[key], int)):
                raise McpFailure('schema_error', 'ModelWarden returned an invalid error timestamp')
        if 'fingerprint' in record and record['fingerprint'] is not None and (not isinstance(record['fingerprint'], str)):
            raise McpFailure('schema_error', 'ModelWarden returned an invalid error fingerprint')
        groups.append({key: record[key] for key in ('id', 'category', 'severity', 'count', 'first_seen_ms', 'last_seen_ms', 'timestamp_ms', 'fingerprint') if key in record})
    result = {'groups': groups, 'total': value['total']}
    for key in ('offset', 'start', 'limit', 'severity'):
        if key in value:
            if key == 'severity' and (not isinstance(value[key], str)):
                raise McpFailure('schema_error', 'ModelWarden returned an invalid error severity filter')
            if key != 'severity' and (isinstance(value[key], bool) or not isinstance(value[key], int)):
                raise McpFailure('schema_error', 'ModelWarden returned an invalid error pagination field')
            result[key] = value[key]
    if isinstance(value.get('persistence'), dict):
        persistence = value['persistence']
        expected_types = {'enabled': bool, 'failed': bool, 'dropped_records': int, 'capacity': int, 'history_included': bool, 'retention_days': int}
        for key, expected in expected_types.items():
            if key in persistence and (isinstance(persistence[key], bool) and expected is int or not isinstance(persistence[key], expected)):
                raise McpFailure('schema_error', 'ModelWarden returned an invalid error persistence field')
        result['persistence'] = {key: persistence[key] for key in ('enabled', 'failed', 'dropped_records', 'capacity', 'history_included', 'retention_days') if key in persistence}
    return result

def _project(name: str, value: Any) -> Any:
    _expect(name, value)
    if name == 'health':
        return {'status': value['status']}
    if name == 'models':
        return {'object': value.get('object', 'list'), 'data': [_project_model_item(item) for item in value['data']], 'models': [_project_codex_model(item) for item in value['models']]}
    if name == 'providers':
        return _project_providers(value)
    if name == 'provider_health':
        return _project_provider_health(value)
    if name == 'audit':
        return _project_audit(value)
    if name == 'errors':
        return _project_errors(value)
    raise McpFailure('schema_error', 'ModelWarden returned an unknown response shape')

def _key_is_sensitive(key: str) -> bool:
    lowered = key.casefold().replace('-', '_')
    if lowered in SAFE_TOKEN_METRIC_KEYS:
        return False
    return lowered in SENSITIVE_EXACT_KEYS or lowered.endswith(SENSITIVE_KEY_SUFFIXES)

def _sanitize_string(value: str, secret_values: tuple[str, ...]) -> str:
    for secret in secret_values:
        if secret:
            value = value.replace(secret, '[REDACTED]')
    value = BEARER_TEXT.sub('\\1[REDACTED]', value)
    value = SENSITIVE_TEXT.sub('\\1[REDACTED]', value)
    if '://' in value:
        try:
            parsed = urlsplit(value)
            if parsed.scheme in {'http', 'https'} and parsed.netloc:
                host = parsed.hostname or ''
                if ':' in host and (not host.startswith('[')):
                    host = f'[{host}]'
                port = parsed.port
                netloc = host if port is None else f'{host}:{port}'
                value = urlunsplit((parsed.scheme, netloc, parsed.path, '', ''))
        except ValueError:
            pass
    encoded = value.encode('utf-8', errors='replace')
    if len(encoded) > MAX_STRING_BYTES:
        value = encoded[:MAX_STRING_BYTES].decode('utf-8', errors='ignore') + '...[TRUNCATED]'
    return value

def _redact(value: Any, key: str='', secret_values: tuple[str, ...]=()) -> Any:
    if key and _key_is_sensitive(key):
        return '[REDACTED]'
    if isinstance(value, dict):
        return {str(child_key): _redact(child_value, str(child_key), secret_values) for child_key, child_value in value.items()}
    if isinstance(value, list):
        return [_redact(item, key, secret_values) for item in value]
    if isinstance(value, str):
        return _sanitize_string(value, secret_values)
    return value

def _safe_result(value: Any, settings: Settings) -> dict[str, Any]:
    sanitized = _redact(value, secret_values=tuple((secret for secret in (settings.client_api_key, settings.admin_bearer) if secret)))
    try:
        encoded = json.dumps(sanitized, ensure_ascii=True, separators=(',', ':'))
    except (TypeError, ValueError) as error:
        raise McpFailure('schema_error', 'ModelWarden response is not JSON-safe') from error
    if len(encoded.encode('utf-8')) > MAX_RESULT_BYTES:
        raise McpFailure('response_too_large', 'ModelWarden response exceeds the MCP result bound')
    return sanitized

def _limit(arguments: Mapping[str, Any]) -> int:
    unknown = set(arguments) - {'limit'}
    if unknown:
        raise McpFailure('invalid_arguments', 'tool arguments are not supported')
    value = arguments.get('limit', DEFAULT_LIMIT)
    if isinstance(value, bool) or not isinstance(value, int) or (not 1 <= value <= MAX_LIMIT):
        raise McpFailure('invalid_arguments', f'limit must be an integer from 1 to {MAX_LIMIT}')
    return value

TOOL_SPECS: tuple[dict[str, Any], ...] = ({'name': 'modelwarden_health', 'description': 'Read the public ModelWarden process health status.', 'inputSchema': {'type': 'object', 'properties': {}, 'additionalProperties': False}, '_path': '/health', '_schema': 'health'}, {'name': 'modelwarden_models', 'description': 'Read the ModelWarden model and route catalog.', 'inputSchema': {'type': 'object', 'properties': {}, 'additionalProperties': False}, '_path': '/v1/models', '_schema': 'models'}, {'name': 'modelwarden_provider_status', 'description': 'Read configured routes and cached provider health; requires administrator authority.', 'inputSchema': {'type': 'object', 'properties': {}, 'additionalProperties': False}, '_paths': (('/admin/api/v1/providers', 'providers'), ('/admin/api/v1/providers/health', 'provider_health')), '_admin': True}, {'name': 'modelwarden_audit_recent', 'description': 'Read a bounded recent audit event page; requires administrator authority.', 'inputSchema': {'type': 'object', 'properties': {'limit': {'type': 'integer', 'minimum': 1, 'maximum': MAX_LIMIT}}, 'additionalProperties': False}, '_path': '/admin/api/v1/audit', '_schema': 'audit', '_admin': True, '_limited': True}, {'name': 'modelwarden_errors_recent', 'description': 'Read a bounded recent operational error page; requires administrator authority.', 'inputSchema': {'type': 'object', 'properties': {'limit': {'type': 'integer', 'minimum': 1, 'maximum': MAX_LIMIT}}, 'additionalProperties': False}, '_path': '/admin/api/v1/errors', '_schema': 'errors', '_admin': True, '_limited': True}, {'name': 'modelwarden_codex_status', 'description': 'List selectable ModelWarden models and efforts and show profile activation status without exposing credentials; native Codex /status and account quota are available after deactivation and a new thread/process.', 'inputSchema': {'type': 'object', 'properties': {}, 'additionalProperties': False}, '_controller': 'status'}, {'name': 'modelwarden_codex_setup', 'description': 'Install or update the ModelWarden Codex profile without changing native root config or models cache; use the explicit activate action for desktop/root activation.', 'inputSchema': {'type': 'object', 'properties': {'model': {'type': 'string'}, 'effort': {'type': 'string'}, 'refresh_interval_seconds': {'type': 'integer', 'minimum': modelwarden_codex.MIN_REFRESH_INTERVAL_SECONDS, 'maximum': modelwarden_codex.MAX_REFRESH_INTERVAL_SECONDS, 'default': modelwarden_codex.DEFAULT_REFRESH_INTERVAL_SECONDS}, 'disable_auth': {'type': 'boolean', 'default': False, 'description': 'Explicitly remove managed provider authentication; conflicts with configured client credential environment variables.'}}, 'required': ['model', 'effort'], 'additionalProperties': False}, '_controller': 'setup', '_mutating': True}, {'name': 'modelwarden_codex_select', 'description': 'Select an existing ModelWarden model and supported reasoning effort in the managed profile for a fresh Codex process or new thread.', 'inputSchema': {'type': 'object', 'properties': {'model': {'type': 'string'}, 'effort': {'type': 'string'}}, 'required': ['model', 'effort'], 'additionalProperties': False}, '_controller': 'select', '_mutating': True}, {'name': 'modelwarden_codex_refresh', 'description': 'Refresh the validated ModelWarden profile catalog now, preserving selected model and effort; a fresh process consumes catalog changes.', 'inputSchema': {'type': 'object', 'properties': {'force': {'type': 'boolean', 'default': False}}, 'additionalProperties': False}, '_controller': 'refresh', '_mutating': True}, {'name': 'modelwarden_codex_activate', 'description': 'Atomically activate the managed ModelWarden profile in the desktop/root Codex config and capture the latest native root settings for restore.', 'inputSchema': {'type': 'object', 'properties': {}, 'additionalProperties': False}, '_controller': 'activate', '_mutating': True}, {'name': 'modelwarden_codex_deactivate', 'description': 'Atomically deactivate ModelWarden and restore the exact native managed root settings captured at activation; start a new Codex thread/process afterward.', 'inputSchema': {'type': 'object', 'properties': {}, 'additionalProperties': False}, '_controller': 'deactivate', '_mutating': True}, {'name': 'modelwarden_codex_uninstall', 'description': 'Remove the unchanged managed ModelWarden profile and artifacts, restoring the native root first when it is active.', 'inputSchema': {'type': 'object', 'properties': {}, 'additionalProperties': False}, '_controller': 'uninstall', '_mutating': True, '_destructive': True}, {'name': 'modelwarden_codex_hooks_mode', 'description': "Choose how ModelWarden protects Codex tool calls: proxy (profile only, hooks off), hooks (the plugin's hooks check every tool call without proxying inference) or both. Enabling trusts the plugin's two hooks in the root config.toml using Codex's own hook list; proxy removes that trust. status reports without changing anything. Start a new Codex thread/process afterward.", 'inputSchema': {'type': 'object', 'properties': {'mode': {'type': 'string', 'enum': ['proxy', 'hooks', 'both', 'status']}, 'codex_bin': {'type': 'string', 'description': 'Absolute path of the codex executable; default is the one on PATH.'}, 'fail_open': {'type': 'boolean', 'default': False, 'description': 'Let tool calls run when ModelWarden cannot be reached. Default: block them (fail-closed).'}}, 'required': ['mode'], 'additionalProperties': False}, '_controller': 'hooks_mode', '_mutating': True})

def _public_tool(spec: Mapping[str, Any]) -> dict[str, Any]:
    result = {key: value for key, value in spec.items() if not key.startswith('_')}
    default_idempotent = not bool(spec.get('_destructive'))
    result['annotations'] = {'readOnlyHint': not bool(spec.get('_mutating')), 'destructiveHint': bool(spec.get('_destructive')), 'idempotentHint': bool(spec.get('_idempotent', default_idempotent)), 'openWorldHint': False}
    return result

def _tool_error(failure: McpFailure) -> dict[str, Any]:
    error: dict[str, Any] = {'code': failure.code, 'message': failure.message}
    for key, value in failure.details.items():
        safe_value = _safe_server_detail(value, key)
        if safe_value is not None:
            error[key] = safe_value
    return {'ok': False, 'error': error}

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
        raise McpFailure('timeout', 'ModelWarden Codex control exceeded its time bound')
    return min(modelwarden_codex.DEFAULT_TIMEOUT_SECONDS, remaining)

def _controller_tool(action: str, arguments: Mapping[str, Any], *, deadline: float) -> dict[str, Any]:
    try:
        if action not in {'setup', 'hooks_mode'}:
            _ensure_background_refresh()
            _remaining(deadline)
        if action == 'status':
            if arguments:
                raise McpFailure('invalid_arguments', 'tool arguments are not supported')
            return modelwarden_codex.status(deadline=deadline)
        if action == 'setup':
            if set(arguments) - {'model', 'effort', 'refresh_interval_seconds', 'disable_auth'}:
                raise McpFailure('invalid_arguments', 'tool arguments are not supported')
            model = arguments.get('model')
            effort = arguments.get('effort')
            interval = arguments.get('refresh_interval_seconds', modelwarden_codex.DEFAULT_REFRESH_INTERVAL_SECONDS)
            disable_auth = arguments.get('disable_auth', False)
            if not isinstance(model, str) or not isinstance(effort, str):
                raise McpFailure('invalid_arguments', 'model and effort must be strings')
            if isinstance(interval, bool) or not isinstance(interval, int):
                raise McpFailure('invalid_arguments', 'refresh interval must be an integer')
            if not isinstance(disable_auth, bool):
                raise McpFailure('invalid_arguments', 'disable_auth must be a boolean')
            result = modelwarden_codex.setup(model=model, effort=effort, base_url=os.environ.get('MODELWARDEN_BASE_URL', DEFAULT_BASE_URL), refresh_interval_seconds=interval, timeout=_controller_timeout(deadline), disable_auth=disable_auth, deadline=deadline)
            _ensure_background_refresh()
            return result
        if action == 'select':
            if set(arguments) != {'model', 'effort'}:
                raise McpFailure('invalid_arguments', 'model and effort are required')
            model = arguments.get('model')
            effort = arguments.get('effort')
            if not isinstance(model, str) or not isinstance(effort, str):
                raise McpFailure('invalid_arguments', 'model and effort must be strings')
            return modelwarden_codex.select(model=model, effort=effort, timeout=_controller_timeout(deadline), deadline=deadline)
        if action == 'refresh':
            if set(arguments) - {'force'}:
                raise McpFailure('invalid_arguments', 'tool arguments are not supported')
            force = arguments.get('force', False)
            if not isinstance(force, bool):
                raise McpFailure('invalid_arguments', 'force must be a boolean')
            return modelwarden_codex.refresh(force=force, timeout=_controller_timeout(deadline), deadline=deadline)
        if action in {'activate', 'deactivate'}:
            if arguments:
                raise McpFailure('invalid_arguments', 'tool arguments are not supported')
            operation = modelwarden_codex.activate if action == 'activate' else modelwarden_codex.deactivate
            return operation(deadline=deadline)
        if action == 'uninstall':
            if arguments:
                raise McpFailure('invalid_arguments', 'tool arguments are not supported')
            return modelwarden_codex.uninstall(deadline=deadline)
        if action == 'hooks_mode':
            if set(arguments) - {'mode', 'codex_bin', 'fail_open'} or 'mode' not in arguments:
                raise McpFailure('invalid_arguments', 'mode is required; codex_bin and fail_open are optional')
            mode = arguments.get('mode')
            codex_bin = arguments.get('codex_bin')
            fail_open = arguments.get('fail_open', False)
            if not isinstance(mode, str) or mode not in {'proxy', 'hooks', 'both', 'status'}:
                raise McpFailure('invalid_arguments', 'mode must be proxy, hooks, both or status')
            if codex_bin is not None and (not isinstance(codex_bin, str)):
                raise McpFailure('invalid_arguments', 'codex_bin must be a string')
            if not isinstance(fail_open, bool):
                raise McpFailure('invalid_arguments', 'fail_open must be a boolean')
            return modelwarden_codex.hooks_mode(mode=mode, base_url=os.environ.get('MODELWARDEN_BASE_URL', DEFAULT_BASE_URL), codex_bin=codex_bin, fail_open=fail_open, timeout=_controller_timeout(deadline), deadline=deadline)
        raise McpFailure('unknown_tool', 'tool is not available')
    except modelwarden_codex.ControllerError as failure:
        raise McpFailure(failure.code, failure.message) from failure

def _call_tool(name: str, arguments: Any) -> dict[str, Any]:
    spec = next((candidate for candidate in TOOL_SPECS if candidate['name'] == name), None)
    if spec is None:
        raise McpFailure('unknown_tool', 'tool is not available')
    if not isinstance(arguments, dict):
        raise McpFailure('invalid_arguments', 'tool arguments must be an object')
    deadline = time.monotonic() + _tool_deadline_seconds()
    controller_action = spec.get('_controller')
    if isinstance(controller_action, str):
        return _controller_tool(controller_action, arguments, deadline=deadline)
    settings = load_settings()
    query: Mapping[str, Any] | None = None
    if spec.get('_limited'):
        query = {'limit': _limit(arguments)}
    elif arguments:
        raise McpFailure('invalid_arguments', 'tool arguments are not supported')
    admin = bool(spec.get('_admin'))
    if '_paths' in spec:
        combined: dict[str, Any] = {}
        for path, schema in spec['_paths']:
            response = _get(settings, path, deadline=deadline, admin=admin)
            combined[schema] = _project(schema, response.value)
        return {'ok': True, 'data': _safe_result(combined, settings)}
    path = str(spec['_path'])
    response = _get(settings, path, deadline=deadline, admin=admin, client=path == '/v1/models', query=query)
    return {'ok': True, 'data': _safe_result(_project(str(spec['_schema']), response.value), settings)}

def _partial_page_note(value: Mapping[str, Any]) -> str:
    data = value.get('data')
    if not isinstance(data, Mapping) or data.get('complete') is not False:
        return ''
    reason = data.get('incomplete_reason') or 'history_window_truncated'
    return f'partial page: rows before a truncated day window may be missing ({reason})'

def _text(value: Mapping[str, Any]) -> str:
    try:
        output = json.dumps(value, ensure_ascii=True, separators=(',', ':'))
    except (TypeError, ValueError):
        output = '{"ok":false,"error":{"code":"serialization_error","message":"result could not be serialized"}}'
    note = _partial_page_note(value)
    return f'{note}\n{output}' if note else output

def _tool_result(name: str, arguments: Any) -> dict[str, Any]:
    try:
        value = _call_tool(name, arguments)
    except McpFailure as failure:
        value = _tool_error(failure)
    except Exception:
        value = {'ok': False, 'error': {'code': 'internal_error', 'message': 'MCP tool execution failed'}}
    return {'content': [{'type': 'text', 'text': _text(value)}], 'structuredContent': value, 'isError': not value.get('ok', False)}

def _response(request_id: Any, result: Any) -> dict[str, Any]:
    return {'jsonrpc': '2.0', 'id': request_id, 'result': result}

def _error(request_id: Any, code: int, message: str, data: Mapping[str, Any] | None=None) -> dict[str, Any]:
    value: dict[str, Any] = {'code': code, 'message': message}
    if data:
        value['data'] = dict(data)
    return {'jsonrpc': '2.0', 'id': request_id, 'error': value}

def _validate_json_tree(value: Any) -> None:
    stack: list[tuple[Any, int]] = [(value, 0)]
    nodes = 0
    while stack:
        current, depth = stack.pop()
        nodes += 1
        if nodes > MAX_JSON_NODES or depth > MAX_JSON_DEPTH:
            raise McpFailure('message_too_complex', 'JSON-RPC message exceeds the structural bound')
        if isinstance(current, dict):
            stack.extend(((child, depth + 1) for child in current.values()))
        elif isinstance(current, list):
            stack.extend(((child, depth + 1) for child in current))

def _reject_constant(_value: str) -> Any:
    raise ValueError('non-standard JSON number')

def _parse_input(raw_line: bytes) -> Any:
    if len(raw_line) > MAX_STDIN_MESSAGE_BYTES:
        raise McpFailure('message_too_large', 'JSON-RPC message exceeds the byte bound')
    try:
        text = raw_line.decode('utf-8')
    except UnicodeDecodeError as error:
        raise McpFailure('malformed_json', 'JSON-RPC message is not UTF-8') from error
    try:
        message = json.loads(text, parse_constant=_reject_constant)
    except (json.JSONDecodeError, RecursionError, ValueError) as error:
        raise McpFailure('malformed_json', 'JSON-RPC message is malformed') from error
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
    if not isinstance(message, dict) or message.get('jsonrpc') != '2.0':
        return (_error(None, -32600, 'Invalid Request'), False)
    if 'id' in message and (not _valid_request_id(message.get('id'))):
        return (_error(None, -32600, 'Invalid Request', {'code': 'invalid_request_id'}), False)
    request_id = message.get('id')
    method = message.get('method')
    if not isinstance(method, str):
        return (_error(request_id, -32600, 'Invalid Request'), False)
    is_notification = 'id' not in message
    params = message.get('params', {})
    if params is None:
        params = {}
    if method in {'notifications/initialized', 'notifications/cancelled', 'notifications/progress', 'notifications/message'}:
        return (None, False)
    if method == 'exit':
        return (None, True)
    if method == 'initialize':
        if not isinstance(params, dict):
            response = _error(request_id, -32602, 'Invalid params')
        else:
            requested_version = params.get('protocolVersion')
            protocol_version = requested_version if requested_version in SUPPORTED_PROTOCOL_VERSIONS else LATEST_PROTOCOL_VERSION
            response = _response(request_id, {'protocolVersion': protocol_version, 'capabilities': {'tools': {'listChanged': False}, 'resources': {'subscribe': False, 'listChanged': False}}, 'serverInfo': {'name': SERVER_NAME, 'version': SERVER_VERSION}})
        return (None if is_notification else response, False)
    if method == 'ping':
        response = _response(request_id, {})
        return (None if is_notification else response, False)
    if method == 'shutdown':
        response = _response(request_id, {})
        return (None if is_notification else response, True)
    if method == 'resources/list':
        response = _response(request_id, {'resources': []}) if isinstance(params, dict) else _error(request_id, -32602, 'Invalid params')
        return (None if is_notification else response, False)
    if method == 'resources/templates/list':
        response = _response(request_id, {'resourceTemplates': []}) if isinstance(params, dict) else _error(request_id, -32602, 'Invalid params')
        return (None if is_notification else response, False)
    if method == 'tools/list':
        if not isinstance(params, dict):
            response = _error(request_id, -32602, 'Invalid params')
        else:
            response = _response(request_id, {'tools': [_public_tool(spec) for spec in TOOL_SPECS]})
        return (None if is_notification else response, False)
    if method == 'tools/call':
        if not isinstance(params, dict) or not isinstance(params.get('name'), str):
            response = _error(request_id, -32602, 'Invalid params')
        elif set(params) - {'name', 'arguments', '_meta'}:
            response = _error(request_id, -32602, 'Invalid params', {'code': 'unsupported_tool_parameters'})
        elif '_meta' in params and (not isinstance(params['_meta'], dict)):
            response = _error(request_id, -32602, 'Invalid params', {'code': 'invalid_tool_metadata'})
        else:
            name = params['name']
            if not any((spec['name'] == name for spec in TOOL_SPECS)):
                response = _error(request_id, -32602, 'Unknown tool', {'code': 'unknown_tool'})
            else:
                response = _response(request_id, _tool_result(name, params.get('arguments', {})))
        return (None if is_notification else response, False)
    response = _error(request_id, -32601, 'Method not found')
    return (None if is_notification else response, False)

def _write(value: Mapping[str, Any]) -> None:
    sys.stdout.write(json.dumps(value, ensure_ascii=True, separators=(',', ':')) + '\n')
    sys.stdout.flush()

def main() -> int:
    try:
        _ensure_background_refresh()
    except Exception:
        pass
    stdin = sys.stdin.buffer
    while True:
        raw_line = stdin.readline(MAX_STDIN_MESSAGE_BYTES + 1)
        if not raw_line:
            break
        if len(raw_line) > MAX_STDIN_MESSAGE_BYTES:
            while not raw_line.endswith(b'\n'):
                raw_line = stdin.readline(MAX_STDIN_MESSAGE_BYTES + 1)
                if not raw_line:
                    break
            _write(_error(None, -32600, 'Invalid Request', {'code': 'message_too_large'}))
            continue
        try:
            if not raw_line.strip():
                continue
            message = _parse_input(raw_line)
        except McpFailure as failure:
            code = -32600 if failure.code in {'message_too_large', 'message_too_complex'} else -32700
            _write(_error(None, code, 'Invalid Request' if code == -32600 else 'Parse error', {'code': failure.code}))
            continue
        try:
            response, should_exit = _dispatch(message)
        except Exception:
            response, should_exit = (_error(message.get('id') if isinstance(message, dict) else None, -32603, 'Internal error'), False)
        if response is not None:
            _write(response)
        if should_exit:
            break
    return 0
if __name__ == '__main__':
    raise SystemExit(main())
