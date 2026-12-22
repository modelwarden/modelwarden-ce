#!/usr/bin/env python3
"""Fetch ModelWarden's native Codex catalog and optionally write it atomically.

The default operation prints a validated {"models": [...]} catalog to stdout.
--write-catalog is the only mutating operation and writes only the caller-
selected path; it never reads or writes HOME/CODEX_HOME or client configuration.
"""

from __future__ import annotations

import argparse
import errno
import http.client
import importlib.util
import io
import json
import os
import re
import socket
import stat
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping
from urllib.parse import urlsplit, urlunsplit

# Native Windows has no fcntl. The controller loads this module at import time, so the import is
# optional; catalog writes (setup and refresh, both refused on Windows for now) need it and refuse
# without it (Codex Windows port C1, plan codex-hooks-windows.md D3).
try:
    import fcntl
except ImportError:  # Windows
    fcntl = None  # type: ignore[assignment]


def _on_windows() -> bool:
    return sys.platform == "win32"

MAX_RESPONSE_BYTES = 1_048_576
DEFAULT_TIMEOUT_SECONDS = 10.0
MAX_TIMEOUT_SECONDS = 30.0
WRITE_LOCK_TIMEOUT_SECONDS = 5.0
_API_ENV_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
# The proxy reports whether inference requires a client key, so a keyless
# client can fail before writing a profile whose every turn would get 401.
CLIENT_AUTH_HEADER = "X-ModelWarden-Client-Auth"
# These are the reasoning values understood by the Codex client.  ``ultra``
# is retained as a catalog/orchestration selector; it is not a provider wire
# value and is translated by the client/provider path before an API request.
ALLOWED_REASONING_EFFORTS = frozenset({"off", "low", "medium", "high", "xhigh", "max", "ultra"})


def _packaged_base_url() -> str:
    path = Path(__file__).with_name("modelwarden_defaults.py")
    spec = importlib.util.spec_from_file_location("modelwarden_catalog_defaults", path)
    if spec is None or spec.loader is None:
        return "http://127.0.0.1:3758"
    module = importlib.util.module_from_spec(spec)
    try:
        spec.loader.exec_module(module)
        return module.packaged_base_url()
    except (OSError, RuntimeError, ValueError):
        return "http://127.0.0.1:3758"

# This is the stock Codex catalog shape emitted by the current ModelWarden
# /v1/models handler. The allowlist prevents an accidental upstream field such
# as a credential or diagnostic context from entering model_catalog_json.
CATALOG_FIELDS = (
    "additional_speed_tiers",
    "apply_patch_tool_type",
    "auto_compact_token_limit",
    "auto_review_model_override",
    "availability_nux",
    "base_instructions",
    "comp_hash",
    "context_window",
    "default_reasoning_level",
    "default_reasoning_summary",
    "default_service_tier",
    "default_verbosity",
    "description",
    "display_name",
    "effective_context_window_percent",
    "experimental_supported_tools",
    "include_skills_usage_instructions",
    "input_modalities",
    "max_context_window",
    "model_messages",
    "multi_agent_version",
    "priority",
    "service_tiers",
    "shell_type",
    "slug",
    "support_verbosity",
    "supported_in_api",
    "supported_reasoning_levels",
    "supports_image_detail_original",
    "supports_parallel_tool_calls",
    "supports_reasoning_summaries",
    "supports_reasoning_summary_parameter",
    "supports_search_tool",
    "tool_mode",
    "truncation_policy",
    "upgrade",
    "use_responses_lite",
    "visibility",
    "web_search_tool_type",
)

_REQUIRED_FIELDS = frozenset(CATALOG_FIELDS)
_REQUIRED_STRINGS = (
    "slug",
    "display_name",
    "description",
    "shell_type",
    "visibility",
    "base_instructions",
    "comp_hash",
    "default_reasoning_summary",
    "web_search_tool_type",
)
_REQUIRED_BOOLS = (
    "supported_in_api",
    "include_skills_usage_instructions",
    "support_verbosity",
    "supports_reasoning_summaries",
    "supports_reasoning_summary_parameter",
    "supports_parallel_tool_calls",
    "supports_image_detail_original",
    "supports_search_tool",
    "use_responses_lite",
)
_REQUIRED_INTS = (
    "priority",
    "effective_context_window_percent",
)
_REQUIRED_LISTS = (
    "additional_speed_tiers",
    "experimental_supported_tools",
    "input_modalities",
    "service_tiers",
)
_OPTIONAL_STRING_OR_NULL = (
    "apply_patch_tool_type",
    "default_reasoning_level",
    "default_verbosity",
    "default_service_tier",
    "multi_agent_version",
)
_NULL_FIELDS = (
    "auto_compact_token_limit",
    "availability_nux",
    "model_messages",
    "auto_review_model_override",
    "tool_mode",
    "upgrade",
)


class CatalogError(RuntimeError):
    """A safe, user-facing catalog failure without upstream response content."""


def _fail(message: str) -> CatalogError:
    return CatalogError(message)


def _validate_http_bearer(api_key: str) -> str:
    """Reject header values that http.client cannot safely encode."""

    if not isinstance(api_key, str) or not api_key:
        raise _fail("configured API key is invalid")
    try:
        encoded = api_key.encode("ascii")
    except UnicodeEncodeError as error:
        raise _fail("configured API key is invalid for an HTTP bearer header") from error
    if len(encoded) > 16 * 1024 or any(byte <= 0x20 or byte == 0x7F for byte in encoded):
        raise _fail("configured API key is invalid")
    return api_key


def _is_loopback_host(hostname: str) -> bool:
    host = hostname.lower().strip("[]")
    if host in {"localhost", "::1"}:
        return True
    parts = host.split(".")
    if len(parts) == 4 and all(part.isdigit() and (part == "0" or not part.startswith("0")) and int(part) <= 255 for part in parts):
        return parts[0] == "127"
    return False


def _models_url(base_url: str) -> str:
    if not isinstance(base_url, str) or not base_url:
        raise _fail("ModelWarden base URL is required")
    if any(char.isspace() for char in base_url):
        raise _fail("ModelWarden base URL contains whitespace")
    parsed = urlsplit(base_url)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise _fail("ModelWarden base URL must use http or https")
    if parsed.scheme == "http" and not _is_loopback_host(parsed.hostname):
        raise _fail("non-loopback ModelWarden base URLs must use https://")
    if parsed.username is not None or parsed.password is not None:
        raise _fail("ModelWarden base URL must not contain credentials")
    if parsed.query or parsed.fragment:
        raise _fail("ModelWarden base URL must not contain a query or fragment")
    path = parsed.path.rstrip("/")
    if path.endswith("/v1"):
        path = path[:-3].rstrip("/")
    return urlunsplit((parsed.scheme, parsed.netloc, f"{path}/v1/models", "", ""))


def _remaining(deadline: float) -> float:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise _fail("ModelWarden catalog request timed out")
    return remaining


class _DeadlineReader(io.RawIOBase):
    """Apply the total deadline to every underlying socket read."""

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
    if content_length is not None:
        try:
            declared = int(content_length)
        except ValueError as error:
            raise _fail("ModelWarden returned an invalid response length") from error
        if declared < 0 or declared > MAX_RESPONSE_BYTES:
            raise _fail("ModelWarden catalog exceeds the response bound")
    chunks: list[bytes] = []
    total = 0
    while True:
        _remaining(deadline)
        _set_socket_deadline(connection, deadline, preferred_timeout)
        chunk_size = min(32 * 1024, MAX_RESPONSE_BYTES - total + 1)
        reader = getattr(response, "read1", None)
        chunk = reader(chunk_size) if callable(reader) else response.read(chunk_size)
        if not chunk:
            break
        chunks.append(chunk)
        total += len(chunk)
        if total > MAX_RESPONSE_BYTES:
            raise _fail("ModelWarden catalog exceeds the response bound")
    return b"".join(chunks)


def _fetch_payload_with_key(
    base_url: str,
    api_key: str | None,
    timeout: float,
) -> tuple[Mapping[str, Any], str | None]:
    if api_key is not None:
        api_key = _validate_http_bearer(api_key)
    headers = {"Accept": "application/json", "Connection": "close"}
    if api_key is not None:
        headers["Authorization"] = f"Bearer {api_key}"
    url = _models_url(base_url)
    parsed = urlsplit(url)
    try:
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
    except ValueError:
        raise _fail("ModelWarden base URL has an invalid port") from None
    deadline = time.monotonic() + timeout
    connection: http.client.HTTPConnection | http.client.HTTPSConnection
    if parsed.scheme == "https":
        connection = http.client.HTTPSConnection(parsed.hostname, port, timeout=timeout)
    else:
        connection = http.client.HTTPConnection(parsed.hostname, port, timeout=timeout)

    def response_factory(sock: socket.socket, *args: Any, **kwargs: Any) -> http.client.HTTPResponse:
        return http.client.HTTPResponse(
            _DeadlineResponseSocket(sock, deadline, timeout), *args, **kwargs
        )

    connection.response_class = response_factory
    try:
        connection.request("GET", parsed.path or "/", headers=headers)
        _set_socket_deadline(connection, deadline, timeout)
        response = connection.getresponse()
        _set_socket_deadline(connection, deadline, timeout)
        if 300 <= response.status < 400:
            raise _fail("ModelWarden catalog redirect was rejected")
        if response.status == 401:
            raise _fail("ModelWarden rejected the client API key (HTTP 401)")
        if response.status != 200:
            raise _fail(f"ModelWarden catalog request returned HTTP {response.status}")
        if api_key is None and (response.getheader(CLIENT_AUTH_HEADER) or "").strip().lower() == "required":
            raise _fail("ModelWarden requires a client API key; configure one and rerun setup")
        body = _read_bounded(response, connection, deadline, timeout)
    except CatalogError:
        raise
    except (TimeoutError, socket.timeout):
        raise _fail("ModelWarden catalog request timed out") from None
    except (ConnectionError, http.client.HTTPException, OSError):
        raise _fail("ModelWarden catalog endpoint is unavailable") from None
    except (UnicodeEncodeError, ValueError):
        raise _fail("configured API key is invalid for an HTTP request") from None
    finally:
        connection.close()

    try:
        decoded = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise _fail("ModelWarden returned malformed catalog JSON") from None
    if not isinstance(decoded, dict):
        raise _fail("ModelWarden returned an invalid catalog object")
    return decoded, api_key


def _fetch_payload(base_url: str, api_key_env: str, timeout: float) -> tuple[Mapping[str, Any], str | None]:
    if not _API_ENV_RE.fullmatch(api_key_env):
        raise _fail("API-key environment name is invalid")
    return _fetch_payload_with_key(base_url, os.environ.get(api_key_env), timeout)


def _require_string(item: Mapping[str, Any], key: str, *, non_empty: bool = True) -> str:
    value = item.get(key)
    if not isinstance(value, str) or (non_empty and not value.strip()):
        raise _fail(f"native model metadata has an invalid {key}")
    return value


def _require_bool(item: Mapping[str, Any], key: str) -> bool:
    value = item.get(key)
    if not isinstance(value, bool):
        raise _fail(f"native model metadata has an invalid {key}")
    return value


def _require_int(item: Mapping[str, Any], key: str, *, positive: bool = False) -> int:
    value = item.get(key)
    if isinstance(value, bool) or not isinstance(value, int) or (positive and value <= 0):
        raise _fail(f"native model metadata has an invalid {key}")
    return value


def _validate_native_model(item: Any, index: int) -> dict[str, Any]:
    if not isinstance(item, dict):
        raise _fail(f"native model metadata at index {index} is not an object")
    missing = sorted(_REQUIRED_FIELDS - item.keys())
    if missing:
        raise _fail("native model metadata is missing required fields")
    for key in _REQUIRED_STRINGS:
        _require_string(item, key)
    for key in _REQUIRED_BOOLS:
        _require_bool(item, key)
    for key in _REQUIRED_INTS:
        _require_int(item, key)
    for key in ("context_window", "max_context_window"):
        if item[key] is not None:
            value = _require_int(item, key)
            if value < 0:
                raise _fail("native model metadata has a negative context limit")
    if (
        not isinstance(item["visibility"], str)
        or item["visibility"] not in ("list", "hide")
        or item["supported_in_api"] is not True
    ):
        raise _fail("native model metadata is not public")
    if not 0 <= item["effective_context_window_percent"] <= 100:
        raise _fail("native model metadata has an invalid context percentage")

    for key in _REQUIRED_LISTS:
        if not isinstance(item[key], list):
            raise _fail(f"native model metadata has an invalid {key}")
    if not all(isinstance(value, str) and value.strip() for value in item["input_modalities"]):
        raise _fail("native model metadata has invalid input modalities")
    if not set(item["input_modalities"]) <= {"text", "image", "audio", "video"}:
        raise _fail("native model metadata has an unsupported Codex input modality")

    levels = item["supported_reasoning_levels"]
    if not isinstance(levels, list):
        raise _fail("native model metadata has invalid reasoning levels")
    efforts: set[str] = set()
    for level in levels:
        if not isinstance(level, dict):
            raise _fail("native model metadata has an invalid reasoning level")
        if set(level) != {"effort", "description"}:
            raise _fail("native model metadata has an invalid reasoning level shape")
        effort = _require_string(level, "effort")
        _require_string(level, "description")
        if effort not in ALLOWED_REASONING_EFFORTS:
            raise _fail("native model metadata has an unsupported reasoning effort")
        if effort in efforts:
            raise _fail("native model metadata has duplicate reasoning levels")
        efforts.add(effort)
    if "ultra" in efforts and "max" not in efforts:
        raise _fail("native model metadata has an Ultra reasoning level without max backing")
    if item["default_reasoning_level"] is not None and item["default_reasoning_level"] not in efforts:
        raise _fail("native model metadata has an unsupported default reasoning level")

    truncation = item["truncation_policy"]
    if not isinstance(truncation, dict):
        raise _fail("native model metadata has an invalid truncation policy")
    if set(truncation) != {"mode", "limit"}:
        raise _fail("native model metadata has an invalid truncation policy shape")
    _require_string(truncation, "mode")
    _require_int(truncation, "limit", positive=True)

    for key in _OPTIONAL_STRING_OR_NULL:
        value = item[key]
        if value is not None and (not isinstance(value, str) or not value.strip()):
            raise _fail(f"native model metadata has an invalid {key}")
    if item["multi_agent_version"] not in (None, "v1", "v2"):
        raise _fail("native model metadata has an invalid multi_agent_version")
    for key in _NULL_FIELDS:
        if item[key] is not None:
            raise _fail(f"native model metadata has an invalid {key}")
    # The server may advertise the single safe Fast service tier.  Keep this
    # allowlist intentionally narrow: arbitrary provider tier labels or
    # nested pricing/credential data must never enter a Codex catalog.
    if item["additional_speed_tiers"] not in ([], ["fast"]):
        raise _fail("native model metadata has an invalid additional_speed_tiers")
    advertises_fast = item["additional_speed_tiers"] == ["fast"]
    if item["service_tiers"]:
        if len(item["service_tiers"]) != 1 or not isinstance(item["service_tiers"][0], dict):
            raise _fail("native model metadata has an invalid service_tiers")
        tier = item["service_tiers"][0]
        if set(tier) != {"id", "name", "description"}:
            raise _fail("native model metadata has an invalid service_tiers")
        if tier.get("id") != "priority" or tier.get("name") != "Fast":
            raise _fail("native model metadata has an invalid service_tiers")
        _require_string(tier, "description")
        # The native client currently leaves this selector unset even when
        # the safe priority tier is advertised; accept the explicit priority
        # value too for server versions that choose it as the default.
        if item["default_service_tier"] not in (None, "priority"):
            raise _fail("native model metadata has an invalid default_service_tier")
    elif item["default_service_tier"] is not None:
        raise _fail("native model metadata has an invalid default_service_tier")
    if advertises_fast != bool(item["service_tiers"]):
        raise _fail("native model metadata has inconsistent Fast/priority metadata")
    if item["experimental_supported_tools"] != []:
        raise _fail("native model metadata has an invalid experimental_supported_tools")

    # Copy only the current stock schema. Unknown fields are intentionally
    # excluded so diagnostic context or credentials cannot enter the catalog.
    normalized = {key: item[key] for key in CATALOG_FIELDS}
    # Older ModelWarden releases included upstream video support in this
    # client-specific array. Stock Codex rejects that enum value and then
    # rejects the entire catalog. Keep generic API capability truth on the
    # server; publish only input kinds this client can consume here.
    normalized["input_modalities"] = [
        value for value in item["input_modalities"] if value != "video"
    ]
    # A present zero is a zero-token window to Codex, causing immediate
    # compaction even for a fresh conversation. Preserve unknown as null,
    # including the sentinel emitted by older ModelWarden releases.
    for key in ("context_window", "max_context_window"):
        normalized[key] = item[key] or None
    normalized["supported_reasoning_levels"] = [
        {"effort": level["effort"], "description": level["description"]}
        for level in levels
    ]
    normalized["truncation_policy"] = {
        "mode": truncation["mode"],
        "limit": truncation["limit"],
    }
    return normalized


def _validate_payload(payload: Mapping[str, Any], api_key: str | None) -> dict[str, list[dict[str, Any]]]:
    if payload.get("object") != "list":
        raise _fail("ModelWarden returned an invalid models envelope")
    data = payload.get("data")
    native = payload.get("models")
    if not isinstance(data, list) or not isinstance(native, list):
        raise _fail("ModelWarden returned an incomplete models envelope")
    if not native:
        # Codex refuses to start with a model_catalog_json that lists no
        # models, so adopting an empty catalog would stop every plugin-mode
        # session. Fail instead and keep the last-known-good catalog.
        raise _fail("ModelWarden returned an empty model catalog")

    data_ids: set[str] = set()
    for entry in data:
        if not isinstance(entry, dict):
            raise _fail("ModelWarden returned malformed public model metadata")
        model_id = entry.get("id")
        if not isinstance(model_id, str) or not model_id.strip() or model_id in data_ids:
            raise _fail("ModelWarden returned duplicate or malformed public model metadata")
        data_ids.add(model_id)

    seen: set[str] = set()
    ordered_models: list[dict[str, Any]] = []
    for index, entry in enumerate(native):
        model = _validate_native_model(entry, index)
        slug = model["slug"]
        if slug in seen:
            raise _fail("ModelWarden returned duplicate native model metadata")
        seen.add(slug)
        ordered_models.append(model)
        if slug not in data_ids:
            raise _fail("native model metadata is not present in the public model list")
        if (
            slug.startswith("_")
            or not isinstance(model["visibility"], str)
            or model["visibility"] not in ("list", "hide")
            or model["supported_in_api"] is not True
        ):
            raise _fail("ModelWarden returned a private native model")

    if len(ordered_models) != len(data) or [model["slug"] for model in ordered_models] != [entry["id"] for entry in data]:
        raise _fail("generic and native model records do not match")

    # Keep every public route and alias in the server's native order. The
    # current handler sorts routes, with accepted evidence deep then general;
    # no model is renamed, synthesized, or silently discarded.
    catalog = {"models": ordered_models}
    if api_key is not None and _contains_secret(catalog, api_key):
        raise _fail("ModelWarden catalog contains the configured credential")
    return catalog


def _render(catalog: Mapping[str, Any]) -> bytes:
    try:
        return (json.dumps(catalog, ensure_ascii=True, indent=2, sort_keys=True) + "\n").encode("utf-8")
    except (TypeError, ValueError):
        raise _fail("validated catalog could not be encoded") from None


def _contains_secret(value: Any, secret: str) -> bool:
    if isinstance(value, str):
        return secret in value
    if isinstance(value, Mapping):
        return any(_contains_secret(key, secret) or _contains_secret(child, secret) for key, child in value.items())
    if isinstance(value, list):
        return any(_contains_secret(child, secret) for child in value)
    return False


NATIVE_CACHE_SCHEMA_VERSION = 1
MAX_NATIVE_CACHE_MODELS = 256


def _validate_native_cache(payload: Any) -> dict[str, Any]:
    """Validate and retain a client-owned ``models_cache.json`` envelope.

    The native cache is deliberately kept as raw JSON records.  Passing it
    through ``CATALOG_FIELDS`` would silently discard client-version-specific
    fields such as Ultra/Fast descriptions and the cache-only capability flags.
    """

    if not isinstance(payload, dict) or set(payload) not in (
        {"fetched_at", "etag", "client_version", "models"},
        {"schema_version", "fetched_at", "etag", "client_version", "models"},
    ):
        raise _fail("native Codex cache has an unsupported schema")
    if "schema_version" in payload and payload["schema_version"] != NATIVE_CACHE_SCHEMA_VERSION:
        raise _fail("native Codex cache has an unsupported schema")
    for key in ("fetched_at", "etag", "client_version"):
        if not isinstance(payload[key], str):
            raise _fail("native Codex cache has an invalid metadata field")
    models = payload["models"]
    if not isinstance(models, list) or not models or len(models) > MAX_NATIVE_CACHE_MODELS:
        raise _fail("native Codex cache has an invalid model list")
    seen: set[str] = set()
    preserved: list[dict[str, Any]] = []
    for index, record in enumerate(models):
        if not isinstance(record, dict):
            raise _fail(f"native Codex cache model at index {index} is not an object")
        slug = record.get("slug")
        if not isinstance(slug, str) or not slug.strip() or slug in seen:
            raise _fail("native Codex cache has duplicate or invalid model IDs")
        seen.add(slug)
        # JSON round-tripping gives callers an owned copy without inventing a
        # typed schema that could lose fields introduced by a newer client.
        try:
            preserved.append(json.loads(json.dumps(record, ensure_ascii=True)))
        except (TypeError, ValueError):
            raise _fail("native Codex cache contains an unsupported value") from None
    return {
        "schema_version": NATIVE_CACHE_SCHEMA_VERSION,
        "fetched_at": payload["fetched_at"],
        "etag": payload["etag"],
        "client_version": payload["client_version"],
        "models": preserved,
    }


def _read_native_cache(path: Path) -> dict[str, Any]:
    """Read a bounded native cache source without writing to it."""

    try:
        if path.is_symlink() or not path.is_file():
            raise _fail("native Codex cache is unavailable")
        raw = path.read_bytes()
    except OSError:
        raise _fail("native Codex cache is unavailable") from None
    if len(raw) > MAX_RESPONSE_BYTES:
        raise _fail("native Codex cache exceeds its size bound")
    try:
        payload = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise _fail("native Codex cache is invalid JSON") from None
    return _validate_native_cache(payload)


def _record_identifiers(record: Mapping[str, Any]) -> set[str]:
    """Return an ID plus any explicit aliases carried by a source record."""

    identifiers: set[str] = set()
    slug = record.get("slug")
    if isinstance(slug, str):
        identifiers.add(slug)
    aliases = record.get("aliases")
    if isinstance(aliases, list):
        identifiers.update(value for value in aliases if isinstance(value, str))
    return identifiers


def _merge_catalogs(
    native_cache: Mapping[str, Any],
    modelwarden_catalog: Mapping[str, Any],
    route_map: Mapping[str, str] | None = None,
) -> tuple[dict[str, Any], dict[str, dict[str, str]]]:
    """Merge explicit native records and ModelWarden records deterministically.

    A merged profile is all-through-ModelWarden.  Every native ID therefore
    needs an explicit route mapping.  No OpenAI fallback is inferred from a
    missing mapping, and duplicate IDs/aliases are rejected before output.
    """

    native = _validate_native_cache(dict(native_cache))
    modelwarden_models = modelwarden_catalog.get("models")
    if not isinstance(modelwarden_models, list):
        raise _fail("ModelWarden catalog is invalid")
    routes: dict[str, dict[str, Any]] = {}
    for record in modelwarden_models:
        if not isinstance(record, dict) or not isinstance(record.get("slug"), str):
            raise _fail("ModelWarden catalog contains an invalid model")
        identifiers = _record_identifiers(record)
        if not identifiers or identifiers & routes.keys():
            raise _fail("ModelWarden catalog contains duplicate IDs or aliases")
        for identifier in identifiers:
            routes[identifier] = record
    mapping = route_map or {}
    if not isinstance(mapping, Mapping):
        raise _fail("native ModelWarden route mapping is invalid")
    output: list[dict[str, Any]] = []
    provenance: dict[str, dict[str, str]] = {}
    used: set[str] = set()
    for record in native["models"]:
        slug = record["slug"]
        target = mapping.get(slug)
        if not isinstance(target, str) or target not in routes:
            raise _fail("native Codex model has no explicit ModelWarden route mapping")
        identifiers = _record_identifiers(record)
        if identifiers & used or identifiers & routes.keys():
            raise _fail("native and ModelWarden catalog IDs or aliases collide")
        output.append(record)
        used.update(identifiers)
        provenance[slug] = {"source": "native", "route_model": target}
    for record in modelwarden_models:
        assert isinstance(record, dict)
        identifiers = _record_identifiers(record)
        if identifiers & used:
            raise _fail("native and ModelWarden catalog IDs or aliases collide")
        output.append(dict(record))
        used.update(identifiers)
        provenance[str(record["slug"])] = {"source": "modelwarden", "route_model": str(record["slug"])}
    return {"models": output}, provenance


def _set_mode(descriptor: int, mode: int) -> None:
    # Native Windows has no POSIX mode bits (and no os.fchmod before Python 3.13); POSIX keeps the exact mode.
    if not _on_windows():
        os.fchmod(descriptor, mode)


def _backup_candidates(path: Path) -> Any:
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    for suffix in range(1, 1001):
        suffix_text = "" if suffix == 1 else f"-{suffix}"
        yield path.with_name(f"{path.name}.bak-{stamp}{suffix_text}")


def _write_backup(path: Path, existing: bytes, mode: int) -> Path:
    no_follow = getattr(os, "O_NOFOLLOW", 0)
    for candidate in _backup_candidates(path):
        descriptor: int | None = None
        try:
            descriptor = os.open(
                candidate,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL | no_follow,
                mode,
            )
        except OSError as error:
            # ELOOP is possible when a timestamped candidate is a symlink and
            # O_NOFOLLOW is available. Treat both collision forms as occupied
            # names and move to the next candidate without following them.
            if error.errno in {errno.EEXIST, errno.ELOOP}:
                continue
            raise
        try:
            _set_mode(descriptor, mode)
            with os.fdopen(descriptor, "wb") as handle:
                descriptor = None
                handle.write(existing)
                handle.flush()
                os.fsync(handle.fileno())
            return candidate
        except OSError:
            if descriptor is not None:
                os.close(descriptor)
            try:
                candidate.unlink()
            except OSError:
                pass
            raise
    raise _fail("could not reserve a timestamped catalog backup")


def _acquire_directory_lock(directory: Path) -> int:
    if fcntl is None:
        raise _fail("catalog output cannot be locked on this platform")
    try:
        descriptor = os.open(directory, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    except OSError:
        raise _fail("catalog output parent directory is unavailable") from None
    deadline = time.monotonic() + WRITE_LOCK_TIMEOUT_SECONDS
    try:
        while True:
            try:
                fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
                return descriptor
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise _fail("catalog output is busy")
                time.sleep(0.01)
    except CatalogError:
        os.close(descriptor)
        raise
    except OSError:
        os.close(descriptor)
        raise _fail("could not coordinate catalog output") from None


def _destination_snapshot(path: Path) -> tuple[int, int, int, int, int, bytes] | None:
    try:
        metadata = os.lstat(path)
    except FileNotFoundError:
        return None
    if not stat.S_ISREG(metadata.st_mode):
        raise _fail("catalog output must be a regular file")
    try:
        content = path.read_bytes()
    except OSError:
        raise _fail("could not read the existing catalog") from None
    return (
        metadata.st_dev,
        metadata.st_ino,
        metadata.st_size,
        metadata.st_mtime_ns,
        metadata.st_mode & 0o777,
        content,
    )


def _assert_destination_unchanged(
    path: Path,
    snapshot: tuple[int, int, int, int, int, bytes] | None,
) -> None:
    try:
        metadata = os.lstat(path)
    except FileNotFoundError:
        if snapshot is None:
            return
        raise _fail("catalog output changed during refresh")
    if snapshot is None or not stat.S_ISREG(metadata.st_mode):
        raise _fail("catalog output changed during refresh")
    current_identity = (
        metadata.st_dev,
        metadata.st_ino,
        metadata.st_size,
        metadata.st_mtime_ns,
        metadata.st_mode & 0o777,
    )
    if current_identity != snapshot[:5]:
        raise _fail("catalog output changed during refresh")
    try:
        current_content = path.read_bytes()
    except OSError:
        raise _fail("catalog output changed during refresh") from None
    if current_content != snapshot[5]:
        raise _fail("catalog output changed during refresh")


def _write_temporary(path: Path, rendered: bytes, mode: int) -> Path:
    try:
        with tempfile.NamedTemporaryFile(
            dir=path.parent,
            prefix=f".{path.name}.",
            suffix=".tmp",
            mode="wb",
            delete=False,
        ) as handle:
            temporary = Path(handle.name)
            _set_mode(handle.fileno(), mode)
            handle.write(rendered)
            handle.flush()
            os.fsync(handle.fileno())
        return temporary
    except OSError:
        raise _fail("could not create the temporary catalog") from None


DestinationSnapshot = tuple[int, int, int, int, int, bytes]


def _assert_expected_destination(
    path: Path,
    snapshot: DestinationSnapshot | None,
    expected: DestinationSnapshot | None,
    expected_exists: bool | None,
) -> None:
    if expected_exists is None:
        return
    if expected_exists:
        if expected is None or snapshot != expected:
            raise _fail("catalog output changed during refresh")
    elif snapshot is not None:
        raise _fail("catalog output changed during refresh")


def _write_atomic_locked(
    path: Path,
    rendered: bytes,
    *,
    expected: DestinationSnapshot | None = None,
    expected_exists: bool | None = None,
    mode: int | None = None,
    max_bytes: int | None = None,
) -> str:
    if max_bytes is not None and len(rendered) > max_bytes:
        raise _fail("catalog output exceeds its size bound")
    snapshot = _destination_snapshot(path)
    _assert_expected_destination(path, snapshot, expected, expected_exists)
    existing = None if snapshot is None else snapshot[5]
    output_mode = 0o600 if snapshot is None else snapshot[4]
    if mode is not None:
        if isinstance(mode, bool) or not isinstance(mode, int) or not 0 <= mode <= 0o777:
            raise _fail("catalog output mode is invalid")
        output_mode = mode
    if existing == rendered:
        return f"unchanged: {path}"

    temporary: Path | None = None
    backup: Path | None = None
    replaced = False
    try:
        temporary = _write_temporary(path, rendered, output_mode)
        _assert_destination_unchanged(path, snapshot)
        if existing is not None:
            backup = _write_backup(path, existing, output_mode)
        _assert_destination_unchanged(path, snapshot)
        if snapshot is None:
            # A hard link is the no-replace primitive for a newly-created
            # destination: a concurrent creator wins rather than being
            # clobbered by os.replace.
            try:
                os.link(temporary, path, follow_symlinks=False)
            except FileExistsError:
                raise _fail("catalog output changed during refresh") from None
            replaced = True
            temporary.unlink()
            temporary = None
        else:
            os.replace(temporary, path)
            replaced = True
            temporary = None
    except CatalogError:
        raise
    except OSError:
        raise _fail("could not atomically write the catalog") from None
    finally:
        if temporary is not None:
            try:
                temporary.unlink()
            except OSError:
                pass
        if backup is not None and not replaced:
            try:
                backup.unlink()
            except OSError:
                pass

    if existing is None:
        return f"wrote: {path}"
    return f"replaced: {path}; backup: {backup}"


def _write_atomic(
    path: Path,
    rendered: bytes,
    *,
    expected: DestinationSnapshot | None = None,
    expected_exists: bool | None = None,
    mode: int | None = None,
    directory_lock: bool = True,
    max_bytes: int | None = None,
) -> str:
    if max_bytes is not None and len(rendered) > max_bytes:
        raise _fail("catalog output exceeds its size bound")
    if not path.is_absolute():
        path = path.absolute()
    if path.is_symlink():
        raise _fail("catalog output must not be a symlink")
    if not path.parent.is_dir():
        raise _fail("catalog output parent directory does not exist")
    if not directory_lock:
        # The caller holds its own lock for this file: the Codex controller's state lock, used on
        # native Windows, where a folder cannot be locked.
        return _write_atomic_locked(
            path,
            rendered,
            expected=expected,
            expected_exists=expected_exists,
            mode=mode,
            max_bytes=max_bytes,
        )
    lock = _acquire_directory_lock(path.parent)
    try:
        return _write_atomic_locked(
            path,
            rendered,
            expected=expected,
            expected_exists=expected_exists,
            mode=mode,
            max_bytes=max_bytes,
        )
    finally:
        try:
            fcntl.flock(lock, fcntl.LOCK_UN)
        finally:
            os.close(lock)


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--base-url",
        default=os.environ.get("MODELWARDEN_BASE_URL", _packaged_base_url()),
        help="ModelWarden root URL, or a URL ending in /v1 (default: MODELWARDEN_BASE_URL)",
    )
    parser.add_argument(
        "--api-key-env",
        default="MODELWARDEN_CLIENT_API_KEY",
        help="environment variable containing the client API key",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=DEFAULT_TIMEOUT_SECONDS,
        help=f"bounded request timeout in seconds (0.1-{MAX_TIMEOUT_SECONDS:g})",
    )
    parser.add_argument(
        "--write-catalog",
        metavar="PATH",
        help="explicitly write the validated catalog to this caller-selected path",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    if not 0.1 <= args.timeout <= MAX_TIMEOUT_SECONDS:
        print("error: timeout is outside the allowed bound", file=sys.stderr)
        return 2
    try:
        payload, api_key = _fetch_payload(args.base_url, args.api_key_env, args.timeout)
        catalog = _validate_payload(payload, api_key)
        rendered = _render(catalog)
        if args.write_catalog:
            print(_write_atomic(Path(args.write_catalog), rendered))
        else:
            sys.stdout.buffer.write(rendered)
    except CatalogError as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
