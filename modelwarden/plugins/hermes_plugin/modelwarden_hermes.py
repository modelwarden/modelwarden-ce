#!/usr/bin/env python3
"""ModelWarden safety proxy plugin and shell-hook bridge for Hermes Agent.

Supports both Hermes Agent integration surfaces:
1. Native Hermes Python plugin (`plugin.yaml` + `__init__.py` calling `register(ctx)`),
   registering `pre_tool_call`, `post_tool_call`, `pre_llm_call`, and `/modelwarden-*`
   slash commands.
2. Hermes shell-hook mode (`agent/shell_hooks.py`): reads the hook JSON payload from
   `stdin` and emits either empty stdout (allow / no-op),
   `{"action": "block", "message": "..."}` (block `pre_tool_call`), or
   `{"context": "..."}` (inject context in `pre_llm_call`).

Zero third-party dependencies (Python standard library only).
"""

from __future__ import annotations

import errno
import hashlib
import http.client
import json
import logging
import os
import re
import signal
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping
from urllib.parse import urlsplit

logger = logging.getLogger(__name__)

PLUGIN_VERSION = "1.2.1"
HOOK_CLIENT = "hermes"
DEFAULT_BASE_URL = "http://127.0.0.1:3758"
DEFAULT_TIMEOUT_SECONDS = 600.0
DEFAULT_FAIL_OPEN_TIMEOUT_SECONDS = 570.0
DEFAULT_HOOK_BUDGET_MS = 240_000
MAX_HOOK_TIMEOUT_SECONDS = 3590.0
DEFAULT_CONNECT_TIMEOUT_MS = 1000
DEFAULT_FAILOVER_COOLDOWN_MS = 15_000
ENDPOINT_HEALTH_FILE = "endpoint-health.json"
ENDPOINT_HEALTH_MAX_BYTES = 16 * 1024
CA_CERT_MAX_BYTES = 256 * 1024
OUTCOME_TIMEOUT_SECONDS = 2.0
SESSION_MODE_TIMEOUT_SECONDS = 5.0
SESSION_GOAL_TIMEOUT_SECONDS = 5.0
OFFLINE_PROXY_NOTIFY_TIMEOUT_SECONDS = 2.0
LOCAL_REPORT_TIMEOUT_SECONDS = 1.5
LIVE_PROMPT_TIMEOUT_SECONDS = 1.5
LIVE_PROMPT_MAX_BYTES = 16 * 1024
STOP_TIMEOUT_DEFAULT_MS = 15_000
STOP_FINAL_RESPONSE_MAX_BYTES = 16 * 1024
HEALTH_TIMEOUT_SECONDS = 3.0
MODELS_TIMEOUT_SECONDS = 8.0
KEY_HELPER_TIMEOUT_SECONDS = 10.0
KEY_HELPER_TTL_SECONDS = 300.0
KEY_HELPER_MAX_OUTPUT_BYTES = 16 * 1024
HOLD_SECS_MIN = 10
HOLD_SECS_MAX = 540

MAX_STATE_BYTES = 64 * 1024
MAX_LEDGER_BYTES = 64 * 1024
MAX_KEY_BYTES = 16 * 1024
MAX_RESPONSE_BYTES = 64 * 1024
MAX_OUTCOME_RESPONSE_BYTES = 4 * 1024 * 1024
MAX_MODELS_RESPONSE_BYTES = 4 * 1024 * 1024
OUTPUT_REDACTION_MAX_BYTES = 512 * 1024
STDIN_CHUNK_BYTES = 64 * 1024
MAX_REASON_CHARS = 600
MAX_PENDING_NOTICES_PER_SESSION = 16
MAX_CONTEXT_MESSAGES = 16
MAX_CONTEXT_MESSAGE_CHARS = 4000

SESSION_MODE_MESSAGE_PREFIX = "mw-session-mode-v1"
OWNER_MODE_VERSION = 2
OWNER_MODE_DIR_PARTS = ("session-mode-local", "owner-v2", "hermes")
GLOBAL_SESSION_KEY = "__global__"
DELEGATION_GUARD_TTL_SECONDS = 600.0

MODE_DEFAULT_SECS = 7200
MODE_MIN_SECS = 60
MODE_MAX_SECS = 31_536_000_000
LOCAL_FALLBACK_MAX_SECS = 86_400
MODE_UNIT_SECS: dict[str, int] = {
    "m": 60,
    "h": 3600,
    "d": 86400,
    "w": 604800,
    "y": 31_536_000,
}

FALSE_VALUES = frozenset({"0", "false", "no", "off"})
TRUE_VALUES = frozenset({"1", "true", "yes", "on"})
FAILOVER_HTTP_STATUSES = frozenset({502, 503, 504})
LICENSE_REFUSAL_CODES = frozenset(
    {
        "license_required",
        "update_required",
        "license_api_locked",
        "license_credential_unavailable",
    }
)

AUDIT_URL_RE = re.compile(r"^/admin/audit\?event_id=[0-9a-fA-F-]{36}\Z")
GATEWAY_LABEL_RE = re.compile(r"\A[A-Za-z0-9._-]+\Z")
SESSION_ID_RE = re.compile(r"\A[\x21-\x7e]{1,256}\Z")
DISPLAY_ASCII_RE = re.compile(r"\A[\x20-\x7e]{1,512}\Z")
CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]+")
CANONICAL_IPV4_RE = re.compile(r"\A(?:0|[1-9][0-9]{0,2})(?:\.(?:0|[1-9][0-9]{0,2})){3}\Z")
NUMERIC_IPV4_LIKE_RE = re.compile(
    r"\A(?:0x[0-9a-f]+|0[0-7]+|[0-9]+)(?:\.(?:0x[0-9a-f]+|0[0-7]+|[0-9]+)){0,3}\Z",
    re.IGNORECASE,
)
ASCII_HOST_RE = re.compile(r"\A[a-z0-9.-]+\Z")
IPV6_HOST_RE = re.compile(r"\A\[[0-9a-f:.]+\]\Z")
ENCODED_TRAVERSAL_RE = re.compile(r"%(?:2e|2f|5c)", re.IGNORECASE)
BAD_PERCENT_RE = re.compile(r"%(?![0-9a-f]{2})", re.IGNORECASE)
AUTHORITY_RE = re.compile(r"^(https?)://([^/?#\\]*)", re.IGNORECASE)

JUDGE_USAGE = (
    "ModelWarden: usage: /modelwarden-append-extra-judge-instructions "
    "[instructions | + more instructions | add more instructions | show | clear]. Nothing changed."
)

MW_USAGE = (
    "ModelWarden: usage: /mw disable [duration] (or 'mw disable all 2h'), /mw enable (or 'mw enable all'), "
    "/mw status, /mw refresh, /mw audit [duration], /mw heuristics-only [duration], "
    "/mw goal [text | clear], or /mw judge [instructions | + more | show | clear]."
)

SLASH_COMMAND_DESCRIPTIONS: dict[str, tuple[str, str]] = {
    "mw": (
        "Control ModelWarden (disable 2h, enable, status, refresh, audit 2h, goal, judge)",
        "[disable 2h | enable | status | refresh | audit 2h | goal | judge]",
    ),
    "mw-disable": (
        "Temporarily disable ModelWarden checks (works even if ModelWarden is down; default 2h)",
        "[duration]",
    ),
    "mw-offline": (
        "Alias for /mw-disable: skip ModelWarden tool checks for this session (default 2h)",
        "[duration]",
    ),
    "mw-enable": (
        "Re-enable full ModelWarden checks immediately",
        "",
    ),
    "mw-on": (
        "Alias for /mw-enable: restore full ModelWarden checks immediately",
        "",
    ),
    "modelwarden-disable": (
        "Temporarily disable ModelWarden checks (works even if ModelWarden is down; default 2h)",
        "[duration]",
    ),
    "modelwarden-offline": (
        "Skip ModelWarden tool checks for this session (works even if proxy is down; default 2h, e.g. 30m, 4hours, 7d, forever)",
        "[duration]",
    ),
    "modelwarden-offline-all": (
        "Skip ModelWarden tool checks across all Hermes sessions on this machine (works even if proxy is down)",
        "[duration]",
    ),
    "modelwarden-audit": (
        "ModelWarden Audit mode for this session: record verdicts, block nothing (default 2h)",
        "[duration]",
    ),
    "modelwarden-heuristics-only": (
        "ModelWarden Heuristics-only mode for this session: hard rules block, judge off (default 2h)",
        "[duration]",
    ),
    "modelwarden-enable": (
        "End any active ModelWarden session mode and restore full checks immediately",
        "",
    ),
    "modelwarden-on": (
        "End any active ModelWarden session mode and restore full checks immediately",
        "",
    ),
    "modelwarden-on-all": (
        "End every active ModelWarden override across all Hermes sessions immediately",
        "",
    ),
    "modelwarden-refresh": (
        "Refresh ModelWarden /v1/models route catalog from the active proxy",
        "",
    ),
    "modelwarden-goal": (
        "Pin or clear the session goal held by ModelWarden across compaction",
        "[goal text | clear]",
    ),
    "modelwarden-append-extra-judge-instructions": (
        "Set, append (+/add), show, or clear per-session ModelWarden judge instructions",
        "[instructions | + more | show | clear]",
    ),
    "modelwarden-status": (
        "Show ModelWarden Hermes plugin version, proxy reachability, key source, routes, and fail policy",
        "",
    ),
}

_SLASH_DIRECTIVE_RE = re.compile(
    r"^\s*/?(?:modelwarden[-_](disable[-_]all|offline[-_]all|disable|offline|audit|heuristics[-_]only|enable[-_]all|on[-_]all|enable|on|status|refresh|goal|"
    r"append[-_]extra[-_]judge[-_]instructions)|"
    r"modelwarden\s*:\s*(disable[-_]all|offline[-_]all|disable|offline|audit|heuristics[-_]only|enable[-_]all|on[-_]all|enable|on|status|refresh|goal|"
    r"append[-_]extra[-_]judge[-_]instructions)|"
    r"modelwarden\s+(disable[-_]all|offline[-_]all|disable|offline|audit|heuristics[-_]only|enable[-_]all|on[-_]all|enable|on|status|refresh|goal|"
    r"append[-_]extra[-_]judge[-_]instructions)|"
    r"mw[-_](disable[-_]all|offline[-_]all|disable|offline|audit|heuristics[-_]only|enable[-_]all|on[-_]all|enable|on|status|refresh|goal|judge)|"
    r"mw\s*:\s*(disable[-_]all|offline[-_]all|disable|offline|audit|heuristics[-_]only|enable[-_]all|on[-_]all|enable|on|status|refresh|goal|judge)|"
    r"mw\s+(disable[-_]all|offline[-_]all|disable|offline|audit|heuristics[-_]only|enable[-_]all|on[-_]all|enable|on|status|refresh|goal|judge))(?:\s+([\s\S]*))?\Z",
    re.IGNORECASE,
)

# Already-canonical tool names passed through unchanged.
_CANONICAL_TOOLS = frozenset(
    {"Bash", "Read", "Write", "Edit", "Glob", "Grep", "WebSearch", "WebFetch"}
)

# In-process state (protected by _STATE_LOCK) for native Python plugin mode.
_STATE_LOCK = threading.Lock()
_PENDING_NOTICES: dict[str, list[str]] = {}
_OFFLINE_SESSIONS: dict[str, float] = {}
_RECENT_CONTEXT: dict[str, list[dict[str, str]]] = {}
_LAST_SESSION_ID: str = ""
_HELPER_CACHE: dict[str, tuple[str, float]] = {}
_ACTIVE_DELEGATIONS: list[float] = []
_OUTPUT_REDACTION: dict[str, dict[str, str]] = {}
_STOP_HOOK_ACTIVE_SESSIONS: set[str] = set()
_LAST_HOOK_BUDGET_MS: dict[str, int] = {}
_LAST_USER_PROMPT: dict[str, str] = {}
_LAST_MODELS: list[str] = []
_LAST_MODELS_REFRESHED_AT: float | None = None
_SESSION_HOOK_LOCKS: dict[str, threading.Lock] = {}


def _get_session_hook_lock(session_id: str) -> threading.Lock:
    key = session_id or GLOBAL_SESSION_KEY
    with _STATE_LOCK:
        lock = _SESSION_HOOK_LOCKS.get(key)
        if lock is None:
            if len(_SESSION_HOOK_LOCKS) > 512:
                _SESSION_HOOK_LOCKS.clear()
            lock = threading.Lock()
            _SESSION_HOOK_LOCKS[key] = lock
        return lock


class HookError(Exception):
    """Structured error whose message is safe to show the user (never carries secrets)."""


class KeyResolutionError(HookError):
    """Failure to resolve or read a client API key."""


class DestinationError(HookError):
    """Refused proxy destination URL."""


def _reset_state_for_tests() -> None:
    """Clear in-memory caches and queues (test helper)."""
    global _LAST_SESSION_ID, _LAST_MODELS_REFRESHED_AT
    with _STATE_LOCK:
        _PENDING_NOTICES.clear()
        _OFFLINE_SESSIONS.clear()
        _RECENT_CONTEXT.clear()
        _HELPER_CACHE.clear()
        _ACTIVE_DELEGATIONS.clear()
        _OUTPUT_REDACTION.clear()
        _STOP_HOOK_ACTIVE_SESSIONS.clear()
        _LAST_HOOK_BUDGET_MS.clear()
        _LAST_USER_PROMPT.clear()
        _LAST_MODELS.clear()
        _SESSION_HOOK_LOCKS.clear()
        _LAST_MODELS_REFRESHED_AT = None
        _LAST_SESSION_ID = ""


def _bounded(text: Any, limit: int = MAX_REASON_CHARS) -> str:
    cleaned = CONTROL_CHARS_RE.sub(" ", str(text if text is not None else "")).strip()
    if len(cleaned) <= limit:
        return cleaned
    return cleaned[: limit - 1] + "…"


def sanitize_label(value: Any, max_bytes: int = 256) -> str | None:
    if not isinstance(value, str) or not value:
        return None
    raw = value.encode("utf-8")
    if len(raw) <= max_bytes and GATEWAY_LABEL_RE.match(value):
        return value
    return "mw_" + hashlib.sha256(raw).hexdigest()


def _valid_session_id(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    trimmed = value.strip()
    if not trimmed or not SESSION_ID_RE.match(trimmed):
        return None
    if ".." in trimmed or "/" in trimmed or "\\" in trimmed or "%" in trimmed:
        return None
    return trimmed


def _display_header(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    trimmed = value.strip()
    if trimmed and DISPLAY_ASCII_RE.match(trimmed):
        return trimmed
    return None


def _env_truthy(env: Mapping[str, str], name: str) -> bool:
    return (env.get(name) or "").strip().lower() in TRUE_VALUES


def _env_falsy(env: Mapping[str, str], name: str) -> bool:
    return (env.get(name) or "").strip().lower() in FALSE_VALUES


def _machine_host(env: Mapping[str, str]) -> str | None:
    if _env_falsy(env, "MODELWARDEN_SEND_HOST_IDENTITY"):
        return None
    try:
        return _display_header(socket.gethostname())
    except OSError:
        return None


def _is_canonical_ipv4(host: str) -> bool:
    if not CANONICAL_IPV4_RE.match(host):
        return False
    return all(0 <= int(part) <= 255 for part in host.split("."))


def _is_loopback_host(hostname: str) -> bool:
    host = hostname.lower().strip("[]").rstrip(".")
    if host in ("localhost", "::1"):
        return True
    if _is_canonical_ipv4(host) and host.startswith("127."):
        return True
    return bool(re.fullmatch(r"::(?:ffff:)?7f[0-9a-f]{2}:[0-9a-f]{1,4}", host))


def normalize_base_url(raw: str) -> str:
    url = raw.strip().rstrip("/")
    if url.endswith("/v1"):
        url = url[:-3].rstrip("/")
    return url


def display_base_url(base_url: str) -> str:
    try:
        parts = urlsplit(base_url)
        if parts.scheme.lower() not in ("http", "https") or not parts.hostname:
            return "the configured proxy"
        host = f"[{parts.hostname}]" if ":" in parts.hostname else parts.hostname
        port = f":{parts.port}" if parts.port is not None else ""
        path = parts.path.rstrip("/")
        return f"{parts.scheme.lower()}://{host}{port}{'' if path == '/' else path}"
    except ValueError:
        return "the configured proxy"


def validate_destination(raw: Any) -> str:
    """Validate and normalize a ModelWarden proxy base URL."""
    if not isinstance(raw, str) or not raw.strip() or len(raw) > 8192:
        raise DestinationError("proxy destination URL is missing or invalid")
    value = raw.strip()
    if CONTROL_CHARS_RE.search(raw) or re.search(r"[\s\\]", value) or "?" in value or "#" in value:
        raise DestinationError("proxy destination URL contains disallowed characters")
    match = AUTHORITY_RE.match(value)
    if not match:
        raise DestinationError("proxy destination URL must use http:// or https://")
    scheme = match.group(1).lower()
    authority = match.group(2)
    if "@" in authority:
        raise DestinationError("proxy destination URL must not contain credentials/userinfo")
    try:
        parsed = urlsplit(value)
        _ = parsed.port
    except ValueError as exc:
        raise DestinationError("proxy destination URL has an invalid port") from exc
    if parsed.scheme.lower() != scheme or not parsed.hostname:
        raise DestinationError("proxy destination URL is malformed")

    host_port = authority
    if host_port.startswith("["):
        end = host_port.find("]")
        if end < 0:
            raise DestinationError("proxy destination IPv6 host is malformed")
        raw_host = host_port[: end + 1].lower()
    else:
        colon = host_port.rfind(":")
        raw_host = (host_port[:colon] if colon >= 0 else host_port).lower()

    ascii_host = bool(
        IPV6_HOST_RE.match(raw_host) if raw_host.startswith("[") else ASCII_HOST_RE.match(raw_host)
    )
    numeric_alias = bool(NUMERIC_IPV4_LIKE_RE.match(raw_host)) and not _is_canonical_ipv4(raw_host)
    if not ascii_host or numeric_alias:
        raise DestinationError("proxy destination host is not canonical")

    rest = value[match.end() :]
    raw_path = re.split(r"[?#]", rest, maxsplit=1)[0]
    if (
        any(part in (".", "..") for part in raw_path.split("/"))
        or ENCODED_TRAVERSAL_RE.search(raw_path)
        or BAD_PERCENT_RE.search(raw_path)
    ):
        raise DestinationError("proxy destination path traversal is refused")

    if scheme == "http" and not _is_loopback_host(parsed.hostname):
        raise DestinationError("non-loopback ModelWarden proxy addresses must use https://")

    return normalize_base_url(value)


def _read_owned_file(path: Path, max_bytes: int, *, private: bool = False) -> str:
    """Safely read a bounded regular file owned by the current user (no symlink follow)."""
    flags = os.O_RDONLY
    if sys.platform != "win32":
        flags |= getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise HookError(f"{path.name} is unreadable") from exc
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise HookError(f"{path.name} is not a regular file")
        if sys.platform != "win32" and hasattr(os, "getuid"):
            if info.st_uid != os.getuid():
                raise HookError(f"{path.name} is owned by another user")
            mask = 0o077 if private else 0o022
            if info.st_mode & mask:
                msg = (
                    f"{path.name} is readable by other users"
                    if private
                    else f"{path.name} is writable by other users"
                )
                raise HookError(msg)
        if info.st_size > max_bytes:
            raise HookError(f"{path.name} exceeds size limit")
        with os.fdopen(fd, "rb", closefd=False) as fh:
            data = fh.read(max_bytes + 1)
        if len(data) > max_bytes:
            raise HookError(f"{path.name} exceeds size limit")
        try:
            return data.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise HookError(f"{path.name} is not valid UTF-8") from exc
    finally:
        os.close(fd)


def _process_is_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
        return True
    except PermissionError:
        return True
    except OSError:
        return False


def discovery_file_path(env: Mapping[str, str] | None = None) -> Path | None:
    """Locate ModelWarden's client.json discovery file."""
    environ = env if env is not None else os.environ
    for var in ("MODELWARDEN_CLIENT_FILE", "MODELWARDEN_DISCOVERY_FILE"):
        explicit = (environ.get(var) or "").strip()
        if explicit:
            explicit_path = Path(explicit).expanduser()
            return explicit_path if _is_trusted_explicit_discovery_path(explicit_path) else None
    directory = _canonical_discovery_dir(environ)
    return directory / "client.json" if directory is not None else None


def _normalize_priority(value: Any, fallback: int) -> int:
    if isinstance(value, bool):
        return fallback
    try:
        n = int(value)
    except (TypeError, ValueError):
        return fallback
    return n if n >= 1 else fallback


def _extract_key_spec(entry: Mapping[str, Any] | None) -> dict[str, Any] | None:
    if not isinstance(entry, Mapping):
        return None
    inline = entry.get("apiKey") or entry.get("api_key")
    if isinstance(inline, str) and inline.strip():
        return {"kind": "inline", "value": inline.strip()}
    key_file = entry.get("apiKeyFile") or entry.get("api_key_file")
    if isinstance(key_file, str) and key_file.strip():
        return {"kind": "file", "path": key_file.strip()}
    ck = entry.get("client_key") or entry.get("clientKey")
    if isinstance(ck, Mapping):
        return dict(ck)
    return None


def read_discovery(env: Mapping[str, str] | None = None) -> dict[str, Any]:
    """Read and validate ModelWarden's client.json discovery file."""
    environ = env if env is not None else os.environ
    path = discovery_file_path(environ)
    if path is None or not path.exists():
        return {}
    try:
        doc = json.loads(_read_owned_file(path, MAX_STATE_BYTES, private=False))
    except (HookError, ValueError, OSError):
        return {}
    if not isinstance(doc, dict):
        return {}
    version = doc.get("version")
    if version is not None and version != 1:
        return {}

    top_ca_raw = doc.get("ca_cert_path") or doc.get("caCert")
    top_ca = top_ca_raw.strip() if isinstance(top_ca_raw, str) and top_ca_raw.strip() else None
    top_key = doc.get("client_key") if isinstance(doc.get("client_key"), dict) else None

    endpoints: list[dict[str, Any]] = []
    seen: set[str] = set()
    raw_endpoints = doc.get("endpoints")
    if isinstance(raw_endpoints, list):
        for idx, item in enumerate(raw_endpoints):
            if not isinstance(item, Mapping):
                continue
            raw_url = item.get("base_url") if isinstance(item.get("base_url"), str) else item.get("baseUrl")
            if not isinstance(raw_url, str) or not raw_url.strip():
                continue
            try:
                norm = validate_destination(raw_url)
            except DestinationError:
                continue
            if norm in seen:
                continue
            seen.add(norm)
            priority = _normalize_priority(item.get("priority"), idx + 1)
            ca_raw = item.get("ca_cert_path") or item.get("caCert") or item.get("ca_cert") or item.get("caCertPath")
            ca_cert = ca_raw.strip() if isinstance(ca_raw, str) and ca_raw.strip() else top_ca
            key_spec = _extract_key_spec(item) or top_key
            endpoints.append(
                {
                    "base_url": norm,
                    "priority": priority,
                    "ca_cert": ca_cert,
                    "key_spec": key_spec,
                    "source": "discovery",
                }
            )

    if not endpoints:
        raw_base = doc.get("base_url")
        if isinstance(raw_base, str) and raw_base.strip():
            try:
                norm = validate_destination(raw_base)
                endpoints.append(
                    {
                        "base_url": norm,
                        "priority": 1,
                        "ca_cert": top_ca,
                        "key_spec": top_key,
                        "source": "discovery",
                    }
                )
            except DestinationError:
                return {}

    if not endpoints:
        return {}

    pid = doc.get("pid")
    if pid is not None:
        if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 0:
            return {}
        # A single local endpoint with a dead proxy PID is stale; multi-endpoint
        # failover lists remain usable so traffic fails over to standby peers.
        if len(endpoints) == 1 and not _process_is_alive(pid):
            return {}

    endpoints.sort(key=lambda ep: ep["priority"])
    return {
        "base_url": endpoints[0]["base_url"],
        "endpoints": endpoints,
        "ca_cert": top_ca,
        "client_key": top_key,
        "live_prompt_ping": doc.get("live_prompt_ping") is True,
        "path": str(path),
    }


def read_plugin_settings(env: Mapping[str, str] | None = None) -> dict[str, Any]:
    """Read optional `~/.config/modelwarden/settings.json` (or `MODELWARDEN_SETTINGS_FILE`)."""
    environ = env if env is not None else os.environ
    candidates: list[Path] = []
    explicit = (environ.get("MODELWARDEN_SETTINGS_FILE") or "").strip()
    if explicit:
        candidates.append(Path(explicit).expanduser())
    else:
        mode_dir = session_mode_dir(environ)
        if mode_dir is not None:
            candidates.append(mode_dir / "settings.json")

    for path in candidates:
        if not path.exists():
            continue
        try:
            text = _read_owned_file(path, MAX_STATE_BYTES, private=False)
            doc = json.loads(text)
        except (HookError, ValueError, OSError):
            return {}
        if not isinstance(doc, dict):
            return {}
        has_inline = bool(
            (doc.get("apiKey") or doc.get("api_key"))
            or (isinstance(doc.get("client_key"), Mapping) and doc["client_key"].get("kind") == "inline")
            or any(
                isinstance(ep, Mapping)
                and bool(
                    (ep.get("apiKey") or ep.get("api_key"))
                    or (isinstance(ep.get("client_key"), Mapping) and ep["client_key"].get("kind") == "inline")
                )
                for ep in (doc.get("endpoints") if isinstance(doc.get("endpoints"), list) else [])
            )
        )
        if has_inline:
            try:
                _read_owned_file(path, MAX_STATE_BYTES, private=True)
            except HookError:
                return {}
        return doc
    return {}


def _fnv1a32(text: str) -> int:
    h = 0x811C9DC5
    for b in text.encode("utf-8"):
        h ^= b
        h = (h * 0x01000193) & 0xFFFFFFFF
    return h


def _endpoint_health_file(env: Mapping[str, str] | None = None) -> Path | None:
    mode_dir = session_mode_dir(env)
    return (mode_dir / ENDPOINT_HEALTH_FILE) if mode_dir is not None else None


def read_endpoint_health(env: Mapping[str, str] | None = None) -> dict[str, Any]:
    empty: dict[str, Any] = {"version": 1, "unhealthy": {}}
    path = _endpoint_health_file(env)
    if path is None or not path.exists():
        return empty
    try:
        doc = json.loads(_read_owned_file(path, ENDPOINT_HEALTH_MAX_BYTES, private=True))
    except (HookError, ValueError, OSError):
        return empty
    if not isinstance(doc, dict) or doc.get("version") != 1 or not isinstance(doc.get("unhealthy"), dict):
        return empty
    clean: dict[str, dict[str, int]] = {}
    for k, v in doc["unhealthy"].items():
        if (
            isinstance(k, str)
            and k
            and isinstance(v, Mapping)
            and isinstance(v.get("unhealthy_until_ms"), int)
            and not isinstance(v.get("unhealthy_until_ms"), bool)
            and v["unhealthy_until_ms"] > 0
        ):
            clean[k] = {"unhealthy_until_ms": v["unhealthy_until_ms"]}
    return {"version": 1, "unhealthy": clean}


def write_endpoint_health(
    state: Mapping[str, Any],
    env: Mapping[str, str] | None = None,
    *,
    now_ms: int | None = None,
) -> bool:
    path = _endpoint_health_file(env)
    if path is None:
        return False
    try:
        path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
        raw_unhealthy = state.get("unhealthy") if isinstance(state.get("unhealthy"), Mapping) else {}
        pruned: dict[str, dict[str, int]] = {}
        for k, v in raw_unhealthy.items():
            if (
                isinstance(k, str)
                and k
                and isinstance(v, Mapping)
                and isinstance(v.get("unhealthy_until_ms"), int)
                and v["unhealthy_until_ms"] > 0
                and (now_ms is None or v["unhealthy_until_ms"] > now_ms)
            ):
                pruned[k] = {"unhealthy_until_ms": int(v["unhealthy_until_ms"])}
        data = json.dumps({"version": 1, "unhealthy": pruned}, separators=(",", ":")).encode("utf-8")
        if len(data) > ENDPOINT_HEALTH_MAX_BYTES:
            return False
        fd, tmp_name = tempfile.mkstemp(prefix=".endpoint-health-", suffix=".tmp", dir=str(path.parent))
        try:
            if sys.platform != "win32":
                os.fchmod(fd, 0o600)
            with os.fdopen(fd, "wb") as fh:
                fh.write(data)
            os.replace(tmp_name, path)
        except Exception:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
            raise
        return True
    except OSError:
        return False


def mark_endpoint_unhealthy(
    base_url: str,
    env: Mapping[str, str] | None = None,
    *,
    cooldown_ms: int | None = None,
    now_ms: int | None = None,
) -> bool:
    environ = env if env is not None else os.environ
    now_val = int(time.time() * 1000) if now_ms is None else int(now_ms)
    cd = cooldown_ms if cooldown_ms is not None else _resolve_failover_cooldown_ms(environ)
    health = read_endpoint_health(environ)
    health["unhealthy"][normalize_base_url(base_url)] = {"unhealthy_until_ms": now_val + max(1, int(cd))}
    return write_endpoint_health(health, environ, now_ms=now_val)


def clear_endpoint_unhealthy(
    base_url: str,
    env: Mapping[str, str] | None = None,
    *,
    now_ms: int | None = None,
) -> bool:
    environ = env if env is not None else os.environ
    key = normalize_base_url(base_url)
    health = read_endpoint_health(environ)
    if key not in health["unhealthy"]:
        return False
    del health["unhealthy"][key]
    return write_endpoint_health(health, environ, now_ms=int(time.time() * 1000) if now_ms is None else int(now_ms))


def order_endpoints(
    endpoints: list[dict[str, Any]],
    *,
    session_id: str = "",
    health_state: Mapping[str, Any] | None = None,
    now_ms: int | None = None,
) -> list[dict[str, Any]]:
    if not endpoints:
        return []
    now_val = int(time.time() * 1000) if now_ms is None else int(now_ms)
    unhealthy = health_state.get("unhealthy") if isinstance(health_state, Mapping) and isinstance(health_state.get("unhealthy"), Mapping) else {}
    ready: list[dict[str, Any]] = []
    cooling: list[dict[str, Any]] = []
    for ep in endpoints:
        key = normalize_base_url(ep["base_url"])
        rec = unhealthy.get(key)
        until = rec.get("unhealthy_until_ms") if isinstance(rec, Mapping) else None
        if isinstance(until, int) and now_val < until:
            cooling.append(ep)
        else:
            ready.append(ep)

    def _order_group(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
        by_prio: dict[int, list[dict[str, Any]]] = {}
        for item in items:
            by_prio.setdefault(int(item.get("priority") or 1), []).append(item)
        out: list[dict[str, Any]] = []
        for prio in sorted(by_prio):
            group = by_prio[prio]
            if len(group) <= 1:
                out.extend(group)
            else:
                start = _fnv1a32(session_id or "") % len(group)
                out.extend(group[start:] + group[:start])
        return out

    return _order_group(ready) + _order_group(cooling)


def _resolve_connect_timeout_seconds(env: Mapping[str, str], settings: Mapping[str, Any] | None = None) -> float:
    raw = (env.get("MODELWARDEN_CONNECT_TIMEOUT_MS") or "").strip()
    if not raw and isinstance(settings, Mapping):
        val = settings.get("connectTimeoutMs") or settings.get("connect_timeout_ms")
        raw = str(val) if val is not None else ""
    try:
        ms = int(float(raw)) if raw else DEFAULT_CONNECT_TIMEOUT_MS
        if ms > 0:
            return min(max(1, ms), 60_000) / 1000.0
    except ValueError:
        pass
    return DEFAULT_CONNECT_TIMEOUT_MS / 1000.0


def _resolve_failover_cooldown_ms(env: Mapping[str, str], settings: Mapping[str, Any] | None = None) -> int:
    raw = (env.get("MODELWARDEN_FAILOVER_COOLDOWN_MS") or "").strip()
    if not raw and isinstance(settings, Mapping):
        val = settings.get("failoverCooldownMs") or settings.get("failover_cooldown_ms")
        raw = str(val) if val is not None else ""
    try:
        ms = int(float(raw)) if raw else DEFAULT_FAILOVER_COOLDOWN_MS
        if ms > 0:
            return min(max(1, ms), 3_600_000)
    except ValueError:
        pass
    return DEFAULT_FAILOVER_COOLDOWN_MS


def _resolve_env_ca_cert(env: Mapping[str, str], settings: Mapping[str, Any] | None = None) -> str | None:
    for var in ("MODELWARDEN_CA_CERT", "MODELWARDEN_CA_CERT_PATH"):
        val = (env.get(var) or "").strip()
        if val:
            return val
    if isinstance(settings, Mapping):
        for key in ("caCert", "ca_cert", "ca_cert_path", "caCertPath"):
            val = settings.get(key)
            if isinstance(val, str) and val.strip():
                return val.strip()
    return None


def resolve_endpoints(
    env: Mapping[str, str] | None = None,
    *,
    session_id: str = "",
) -> list[dict[str, Any]]:
    """Resolve ordered proxy endpoints: explicit env > settings.json > client.json > default localhost."""
    environ = env if env is not None else os.environ
    settings = read_plugin_settings(environ)
    discovery = read_discovery(environ)
    disc_by_url = {ep["base_url"]: ep for ep in discovery.get("endpoints", [])}
    env_ca = _resolve_env_ca_cert(environ, settings)
    lb_mode = (environ.get("MODELWARDEN_LOAD_BALANCE") or str(settings.get("load_balance") or settings.get("loadBalance") or "")).strip().lower()
    sticky_lb = lb_mode in ("1", "true", "yes", "on", "sticky", "round_robin")

    raw_urls = (environ.get("MODELWARDEN_URLS") or "").strip()
    if raw_urls:
        out: list[dict[str, Any]] = []
        seen: set[str] = set()
        for idx, token in enumerate(raw_urls.split(",")):
            token = token.strip()
            if not token:
                continue
            norm = validate_destination(token)
            if norm in seen:
                continue
            seen.add(norm)
            matched = disc_by_url.get(norm)
            out.append(
                {
                    "base_url": norm,
                    "priority": 1 if sticky_lb else (idx + 1),
                    "ca_cert": env_ca or (matched["ca_cert"] if matched else None),
                    "key_spec": matched["key_spec"] if matched else None,
                    "source": "MODELWARDEN_URLS",
                }
            )
        if out:
            return order_endpoints(out, session_id=session_id, health_state=read_endpoint_health(environ))

    explicit_base = (environ.get("MODELWARDEN_BASE_URL") or environ.get("MODELWARDEN_URL") or "").strip()
    if explicit_base:
        norm = validate_destination(explicit_base)
        matched = disc_by_url.get(norm)
        return [
            {
                "base_url": norm,
                "priority": 1,
                "ca_cert": env_ca or (matched["ca_cert"] if matched else None),
                # Only reuse client.json's key when pointing at the same discovered origin.
                "key_spec": matched["key_spec"] if matched else None,
                "source": "MODELWARDEN_BASE_URL",
            }
        ]

    raw_settings_eps = settings.get("endpoints") if isinstance(settings.get("endpoints"), list) else []
    if raw_settings_eps:
        s_out: list[dict[str, Any]] = []
        s_seen: set[str] = set()
        top_key = _extract_key_spec(settings)
        for idx, item in enumerate(raw_settings_eps):
            if not isinstance(item, Mapping):
                continue
            raw_u = item.get("base_url") or item.get("baseUrl")
            if not isinstance(raw_u, str) or not raw_u.strip():
                continue
            try:
                norm = validate_destination(raw_u)
            except DestinationError:
                continue
            if norm in s_seen:
                continue
            s_seen.add(norm)
            ep_ca = item.get("ca_cert") or item.get("caCert") or item.get("ca_cert_path") or item.get("caCertPath")
            s_out.append(
                {
                    "base_url": norm,
                    "priority": _normalize_priority(item.get("priority"), 1 if sticky_lb else idx + 1),
                    "ca_cert": (ep_ca.strip() if isinstance(ep_ca, str) and ep_ca.strip() else None) or env_ca,
                    "key_spec": _extract_key_spec(item) or top_key,
                    "source": "settings.json",
                }
            )
        if s_out:
            return order_endpoints(s_out, session_id=session_id, health_state=read_endpoint_health(environ))

    settings_base = settings.get("base_url") or settings.get("baseUrl")
    if isinstance(settings_base, str) and settings_base.strip():
        try:
            norm = validate_destination(settings_base)
            return [
                {
                    "base_url": norm,
                    "priority": 1,
                    "ca_cert": env_ca,
                    "key_spec": _extract_key_spec(settings),
                    "source": "settings.json",
                }
            ]
        except DestinationError:
            pass

    if discovery.get("endpoints"):
        eps = [
            {**ep, "ca_cert": ep.get("ca_cert") or env_ca}
            for ep in discovery["endpoints"]
        ]
        return order_endpoints(eps, session_id=session_id, health_state=read_endpoint_health(environ))

    return [
        {
            "base_url": DEFAULT_BASE_URL,
            "priority": 1,
            "ca_cert": env_ca,
            "key_spec": None,
            "source": "default",
        }
    ]


def _run_key_helper(
    command: str,
    env: Mapping[str, str],
    *,
    force_refresh: bool = False,
    timeout_seconds: float | None = None,
) -> str:
    ttl_raw = (env.get("MODELWARDEN_CLIENT_KEY_HELPER_TTL_SECONDS") or "").strip()
    try:
        ttl = max(0.0, min(86_400.0, float(ttl_raw))) if ttl_raw else KEY_HELPER_TTL_SECONDS
    except ValueError:
        ttl = KEY_HELPER_TTL_SECONDS

    now = time.monotonic()
    if not force_refresh and ttl > 0:
        with _STATE_LOCK:
            cached = _HELPER_CACHE.get(command)
            if cached is not None and (now - cached[1]) < ttl:
                return cached[0]

    effective_timeout = KEY_HELPER_TIMEOUT_SECONDS
    if timeout_seconds is not None:
        effective_timeout = max(0.05, min(KEY_HELPER_TIMEOUT_SECONDS, float(timeout_seconds)))

    shell_cmd = ["cmd", "/c", command] if sys.platform == "win32" else ["sh", "-c", command]
    is_posix = sys.platform != "win32"
    try:
        proc = subprocess.Popen(
            shell_cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            start_new_session=is_posix,
        )
    except OSError as exc:
        raise KeyResolutionError("MODELWARDEN_CLIENT_KEY_HELPER could not be started") from exc

    try:
        stdout_bytes, _ = proc.communicate(timeout=effective_timeout)
    except subprocess.TimeoutExpired as exc:
        if is_posix and proc.pid > 0:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except OSError:
                pass
        try:
            proc.kill()
        except OSError:
            pass
        try:
            proc.communicate(timeout=1.0)
        except Exception:
            pass
        raise KeyResolutionError("MODELWARDEN_CLIENT_KEY_HELPER timed out") from exc

    if proc.returncode != 0:
        raise KeyResolutionError(f"MODELWARDEN_CLIENT_KEY_HELPER exited with status {proc.returncode}")
    raw = (stdout_bytes or b"")[:KEY_HELPER_MAX_OUTPUT_BYTES].decode("utf-8", errors="replace")
    first_line = next((line.strip() for line in raw.splitlines() if line.strip()), "")
    if not first_line or CONTROL_CHARS_RE.search(first_line):
        raise KeyResolutionError("MODELWARDEN_CLIENT_KEY_HELPER returned an empty or invalid key")

    with _STATE_LOCK:
        _HELPER_CACHE[command] = (first_line, now)
    return first_line


def resolve_client_key(
    endpoint: Mapping[str, Any] | None,
    env: Mapping[str, str] | None = None,
    *,
    force_refresh_helper: bool = False,
    helper_timeout_seconds: float | None = None,
) -> tuple[str | None, str]:
    """Resolve `(bearer_key_or_none, source_label)` without ever logging the secret."""
    environ = env if env is not None else os.environ
    for var in ("MODELWARDEN_CLIENT_API_KEY", "MODELWARDEN_API_KEY"):
        val = (environ.get(var) or "").strip()
        if val:
            return val, var

    key_file_env = (environ.get("MODELWARDEN_CLIENT_API_KEY_FILE") or "").strip()
    if key_file_env:
        try:
            text = _read_owned_file(Path(key_file_env).expanduser(), MAX_KEY_BYTES, private=True)
        except HookError as exc:
            raise KeyResolutionError(f"MODELWARDEN_CLIENT_API_KEY_FILE refused: {exc}") from exc
        first = next((line.strip() for line in text.splitlines() if line.strip()), "")
        if not first:
            raise KeyResolutionError("MODELWARDEN_CLIENT_API_KEY_FILE is empty")
        return first, "MODELWARDEN_CLIENT_API_KEY_FILE"

    helper = (environ.get("MODELWARDEN_CLIENT_KEY_HELPER") or "").strip()
    if helper:
        return (
            _run_key_helper(
                helper,
                environ,
                force_refresh=force_refresh_helper,
                timeout_seconds=helper_timeout_seconds,
            ),
            "MODELWARDEN_CLIENT_KEY_HELPER",
        )

    spec = endpoint.get("key_spec") if isinstance(endpoint, Mapping) else None
    if isinstance(spec, Mapping):
        kind = str(spec.get("kind") or "").strip().lower()
        if kind == "none" or not kind:
            return None, "none"
        if kind == "inline":
            val = spec.get("value")
            if isinstance(val, str) and val.strip():
                return val.strip(), "client.json (inline)"
            return None, "none"
        if kind == "file":
            raw_path = spec.get("path")
            if not isinstance(raw_path, str) or not raw_path.strip():
                raise KeyResolutionError("client.json client_key.path is empty")
            try:
                text = _read_owned_file(Path(raw_path).expanduser(), MAX_KEY_BYTES, private=True)
            except HookError as exc:
                raise KeyResolutionError(f"client key file refused: {exc}") from exc
            first = next((line.strip() for line in text.splitlines() if line.strip()), "")
            if not first:
                raise KeyResolutionError("client key file is empty")
            return first, "client.json (file)"
        if kind == "unavailable":
            return None, "unavailable"

    return None, "none"


def _hermes_state_file(env: Mapping[str, str] | None = None) -> Path | None:
    environ = env if env is not None else os.environ
    explicit = (environ.get("MODELWARDEN_HERMES_STATE_FILE") or "").strip()
    if explicit:
        return Path(explicit).expanduser()
    hermes_home = (environ.get("HERMES_HOME") or "").strip()
    if hermes_home:
        return Path(hermes_home).expanduser() / ".modelwarden-state.json"
    home_raw = (environ.get("HOME") or environ.get("USERPROFILE") or "").strip()
    base = Path(home_raw) if home_raw else Path.home()
    return base / ".hermes" / ".modelwarden-state.json"


def _load_persisted_state(env: Mapping[str, str] | None = None) -> dict[str, Any]:
    path = _hermes_state_file(env)
    if path is None or not path.exists():
        return {"offline": {}, "notices": {}}
    try:
        data = json.loads(_read_owned_file(path, MAX_STATE_BYTES, private=True))
    except (HookError, ValueError, OSError):
        return {"offline": {}, "notices": {}}
    if not isinstance(data, dict):
        return {"offline": {}, "notices": {}}
    offline = data.get("offline") if isinstance(data.get("offline"), dict) else {}
    notices = data.get("notices") if isinstance(data.get("notices"), dict) else {}
    return {"offline": offline, "notices": notices}


def _save_persisted_state(state: Mapping[str, Any], env: Mapping[str, str] | None = None) -> None:
    path = _hermes_state_file(env)
    if path is None:
        return
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        payload = json.dumps(state, separators=(",", ":"), sort_keys=True).encode("utf-8")
        if len(payload) > MAX_STATE_BYTES:
            return
        fd, tmp_name = tempfile.mkstemp(prefix=".mw-hermes-", suffix=".tmp", dir=str(path.parent))
        try:
            if sys.platform != "win32":
                os.fchmod(fd, 0o600)
            with os.fdopen(fd, "wb") as fh:
                fh.write(payload)
            os.replace(tmp_name, path)
        except Exception:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
            raise
    except OSError:
        pass


def _canonical_discovery_dir(env: Mapping[str, str] | None = None) -> Path | None:
    environ = env if env is not None else os.environ
    home_raw = (environ.get("HOME") or environ.get("USERPROFILE") or "").strip()
    if sys.platform == "win32":
        appdata = (environ.get("APPDATA") or "").strip()
        return Path(appdata) / "modelwarden" if appdata else None
    if sys.platform == "darwin":
        return Path(home_raw) / "Library" / "Application Support" / "modelwarden" if home_raw else None
    xdg = (environ.get("XDG_CONFIG_HOME") or "").strip()
    if xdg and os.path.isabs(xdg):
        return Path(xdg) / "modelwarden"
    if home_raw:
        return Path(home_raw) / ".config" / "modelwarden"
    return Path.home() / ".config" / "modelwarden"


def _is_trusted_explicit_discovery_path(explicit_path: Path) -> bool:
    """Validate an explicit discovery file path (H32-05).

    Requires an absolute path without '..' segments. On POSIX, checks the
    target (when present), its parent directory, and ancestors with os.lstat to
    reject symlinks, foreign owners, and group/world-writable directories.
    """
    if not explicit_path.is_absolute() or ".." in explicit_path.parts:
        return False
    if os.name != "posix":
        return True
    euid = os.geteuid()
    try:
        target_stat = os.lstat(explicit_path)
    except FileNotFoundError:
        target_stat = None
    except OSError:
        return False
    if target_stat is not None:
        if stat.S_ISLNK(target_stat.st_mode) or not stat.S_ISREG(target_stat.st_mode):
            return False
        if target_stat.st_uid != euid or (target_stat.st_mode & 0o022) != 0:
            return False

    parent = explicit_path.parent
    try:
        parent_stat = os.lstat(parent)
    except OSError:
        return False
    if stat.S_ISLNK(parent_stat.st_mode) or not stat.S_ISDIR(parent_stat.st_mode):
        return False
    if parent_stat.st_uid != euid or (parent_stat.st_mode & 0o022) != 0:
        return False

    for ancestor in parent.parents:
        try:
            anc_stat = os.lstat(ancestor)
        except OSError:
            return False
        if stat.S_ISLNK(anc_stat.st_mode) or not stat.S_ISDIR(anc_stat.st_mode):
            return False
        if anc_stat.st_uid not in (0, euid):
            return False
        if (anc_stat.st_mode & 0o022) != 0 and not (anc_stat.st_mode & stat.S_ISVTX):
            return False
    return True


def session_mode_dir(env: Mapping[str, str] | None = None) -> Path | None:
    """Locate the directory holding ModelWarden's session-mode ledger & local owner overrides."""
    environ = env if env is not None else os.environ
    for var in ("MODELWARDEN_CLIENT_FILE", "MODELWARDEN_DISCOVERY_FILE"):
        explicit = (environ.get(var) or "").strip()
        if explicit:
            explicit_path = Path(explicit).expanduser()
            if not _is_trusted_explicit_discovery_path(explicit_path):
                return None
            return explicit_path.parent
    return _canonical_discovery_dir(environ)


# Pure-Python stdlib Ed25519 verification (RFC 8032 section 5.1.7, verify-only),
# matching codex_plugin so Hermes verifies proxy-signed session-modes.json grants
# without requiring any third-party packages.
_ED_P = 2**255 - 19
_ED_D = -121665 * pow(121666, _ED_P - 2, _ED_P) % _ED_P
_ED_Q = 2**252 + 27742317777372353535851937790883648493
_ED_SQRT_M1 = pow(2, (_ED_P - 1) // 4, _ED_P)


def _ed_point_add(a: tuple[int, int, int, int], b: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    first = (a[1] - a[0]) * (b[1] - b[0]) % _ED_P
    second = (a[1] + a[0]) * (b[1] + b[0]) % _ED_P
    third = 2 * a[3] * b[3] * _ED_D % _ED_P
    fourth = 2 * a[2] * b[2] % _ED_P
    e, f, g, h = second - first, fourth - third, fourth + third, second + first
    return (e * f % _ED_P, g * h % _ED_P, f * g % _ED_P, e * h % _ED_P)


def _ed_point_mul(scalar: int, point: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    result = (0, 1, 1, 0)
    while scalar > 0:
        if scalar & 1:
            result = _ed_point_add(result, point)
        point = _ed_point_add(point, point)
        scalar >>= 1
    return result


def _ed_point_equal(a: tuple[int, int, int, int], b: tuple[int, int, int, int]) -> bool:
    return (a[0] * b[2] - b[0] * a[2]) % _ED_P == 0 and (a[1] * b[2] - b[1] * a[2]) % _ED_P == 0


def _ed_recover_x(y: int, sign: int) -> int | None:
    if y >= _ED_P:
        return None
    x2 = (y * y - 1) * pow(_ED_D * y * y + 1, _ED_P - 2, _ED_P) % _ED_P
    if x2 == 0:
        return None if sign else 0
    x = pow(x2, (_ED_P + 3) // 8, _ED_P)
    if (x * x - x2) % _ED_P != 0:
        x = x * _ED_SQRT_M1 % _ED_P
    if (x * x - x2) % _ED_P != 0:
        return None
    if (x & 1) != sign:
        x = _ED_P - x
    return x


def _ed_decompress(data: bytes) -> tuple[int, int, int, int] | None:
    if len(data) != 32:
        return None
    y = int.from_bytes(data, "little")
    sign = y >> 255
    y &= (1 << 255) - 1
    x = _ed_recover_x(y, sign)
    if x is None:
        return None
    return (x, y, 1, x * y % _ED_P)


_ED_BASE_Y = 4 * pow(5, _ED_P - 2, _ED_P) % _ED_P
_ED_BASE_X = _ed_recover_x(_ED_BASE_Y, 0)
_ED_BASE = (_ED_BASE_X, _ED_BASE_Y, 1, _ED_BASE_X * _ED_BASE_Y % _ED_P) if _ED_BASE_X is not None else (0, 1, 1, 0)


def _ed25519_verify_reference(public: bytes, message: bytes, signature: bytes) -> bool:
    if len(public) != 32 or len(signature) != 64:
        return False
    point_a = _ed_decompress(public)
    point_r = _ed_decompress(signature[:32])
    if point_a is None or point_r is None:
        return False
    s = int.from_bytes(signature[32:], "little")
    if s >= _ED_Q:
        return False
    h = int.from_bytes(hashlib.sha512(signature[:32] + public + message).digest(), "little") % _ED_Q
    return _ed_point_equal(_ed_point_mul(s, _ED_BASE), _ed_point_add(point_r, _ed_point_mul(h, point_a)))


def ed25519_verify(public: bytes, message: bytes, signature: bytes) -> bool:
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    except ImportError:
        return _ed25519_verify_reference(public, message, signature)
    try:
        Ed25519PublicKey.from_public_bytes(public).verify(signature, message)
        return True
    except (InvalidSignature, ValueError):
        return False


def read_signed_proxy_offline_grant(
    session_id: str,
    env: Mapping[str, str] | None = None,
    *,
    now: float | None = None,
) -> dict[str, Any] | None:
    """Verify an unexpired Ed25519-signed Offline grant from the proxy's `session-modes.json`."""
    try:
        sid = _valid_session_id(session_id)
        if not sid:
            return None
        directory = session_mode_dir(env)
        if directory is None:
            return None
        policy = json.loads(_read_owned_file(directory / "session-mode-policy.json", MAX_LEDGER_BYTES, private=True))
        ledger = json.loads(_read_owned_file(directory / "session-modes.json", MAX_LEDGER_BYTES, private=True))
        entries = ledger.get("entries") if isinstance(ledger, dict) else None
        entry = next(
            (
                candidate
                for candidate in (entries if isinstance(entries, list) else [])
                if isinstance(candidate, dict)
                and candidate.get("harness") == HOOK_CLIENT
                and candidate.get("session_id") == sid
                and candidate.get("mode") == "offline"
            ),
            None,
        )
        if entry is None:
            return None
        now_ts = time.time() if now is None else float(now)
        expires_at = entry.get("expires_at")
        if not isinstance(expires_at, int) or isinstance(expires_at, bool) or expires_at <= now_ts:
            return None
        public_key = policy.get("public_key") if isinstance(policy, dict) else None
        signature = entry.get("signature")
        grant_id = entry.get("grant_id")
        if not (isinstance(public_key, str) and re.fullmatch(r"[0-9a-f]{64}", public_key)):
            return None
        if not (isinstance(signature, str) and re.fullmatch(r"[0-9a-f]{128}", signature)) or not isinstance(grant_id, str):
            return None
        message = f"{SESSION_MODE_MESSAGE_PREFIX}\n{HOOK_CLIENT}\n{sid}\noffline\n{expires_at}\n{grant_id}".encode("utf-8")
        if not ed25519_verify(bytes.fromhex(public_key), message, bytes.fromhex(signature)):
            return None
        return {
            "expires_at": float(expires_at),
            "grant_id": grant_id,
            "authority": "signed proxy grant",
        }
    except Exception:
        return None


def _owner_mode_file(session_key: str, env: Mapping[str, str] | None = None) -> Path | None:
    directory = session_mode_dir(env)
    if directory is None:
        return None
    digest = hashlib.sha256(f"{HOOK_CLIENT}\0{session_key}".encode("utf-8")).hexdigest()
    target = directory
    for part in OWNER_MODE_DIR_PARTS:
        target = target / part
    return target / f"{digest}.json"


def _ensure_private_owner_dirs(base_dir: Path) -> Path | None:
    """Create/validate `base_dir/session-mode-local/owner-v2/hermes` as owner-only 0700 dirs."""
    try:
        if not base_dir.exists():
            base_dir.mkdir(parents=True, mode=0o700, exist_ok=True)
        base_stat = os.lstat(base_dir)
        if stat.S_ISLNK(base_stat.st_mode) or not stat.S_ISDIR(base_stat.st_mode):
            return None
        if sys.platform != "win32" and hasattr(os, "getuid"):
            if base_stat.st_uid != os.getuid() or (base_stat.st_mode & 0o022):
                return None

        cur = base_dir
        for part in OWNER_MODE_DIR_PARTS:
            cur = cur / part
            if not cur.exists():
                os.mkdir(cur, 0o700)
                if sys.platform != "win32":
                    os.chmod(cur, 0o700)
            st = os.lstat(cur)
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
                return None
            if sys.platform != "win32" and hasattr(os, "getuid"):
                if st.st_uid != os.getuid() or (st.st_mode & 0o077):
                    return None
        return cur
    except OSError:
        return None


def _read_owner_mode_record(session_key: str, env: Mapping[str, str] | None = None) -> dict[str, Any] | None:
    path = _owner_mode_file(session_key, env)
    if path is None or not path.exists():
        return None
    try:
        doc = json.loads(_read_owned_file(path, MAX_STATE_BYTES, private=True))
    except (HookError, ValueError, OSError):
        return None
    if not isinstance(doc, dict):
        return None
    if doc.get("version") != OWNER_MODE_VERSION or doc.get("client") != HOOK_CLIENT:
        return None
    mode = doc.get("mode")
    if mode not in ("offline", "on"):
        return None
    created = doc.get("created_at")
    expires = doc.get("expires_at")
    if not isinstance(created, (int, float)) or isinstance(created, bool):
        return None
    if not isinstance(expires, (int, float)) or isinstance(expires, bool):
        return None
    return doc


def _write_owner_mode_record(
    session_key: str,
    mode: str,
    *,
    session_id: str,
    created_at: int,
    expires_at: int,
    reported_to_proxy: bool,
    kind: str,
    env: Mapping[str, str] | None = None,
) -> Path | None:
    base_dir = session_mode_dir(env)
    if base_dir is None:
        return None
    owner_dir = _ensure_private_owner_dirs(base_dir)
    if owner_dir is None:
        return None
    path = _owner_mode_file(session_key, env)
    if path is None:
        return None
    payload = {
        "version": OWNER_MODE_VERSION,
        "client": HOOK_CLIENT,
        "session_id": session_id,
        "mode": mode,
        "created_at": int(created_at),
        "expires_at": int(expires_at),
        "reported_to_proxy": bool(reported_to_proxy),
        "kind": kind,
    }
    raw = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    try:
        fd, tmp_name = tempfile.mkstemp(prefix=".owner-v2-", suffix=".tmp", dir=str(owner_dir))
        try:
            if sys.platform != "win32":
                os.fchmod(fd, 0o600)
            with os.fdopen(fd, "wb") as fh:
                fh.write(raw)
            os.replace(tmp_name, path)
        except Exception:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
            raise
        return path
    except OSError:
        return None


def _report_local_override_best_effort(
    record: Mapping[str, Any] | None,
    *,
    ended_at: int,
    env: Mapping[str, str] | None = None,
) -> bool:
    """Best-effort audit report of an unsigned local Offline override once the proxy is reachable."""
    if not isinstance(record, Mapping):
        return False
    if record.get("mode") != "offline" or record.get("reported_to_proxy") is True:
        return False
    sid = str(record.get("session_id") or "hermes-default")
    ended_int = int(ended_at)
    created_at = int(record.get("created_at") or ended_int)
    if created_at > ended_int:
        created_at = ended_int
    raw_expires_at = int(record.get("expires_at") or ended_int)
    clamped_expires_at = min(max(raw_expires_at, created_at), created_at + LOCAL_FALLBACK_MAX_SECS)
    body = {
        "client": HOOK_CLIENT,
        "session_id": sid,
        "origin": "unsigned_local",
        "created_at": created_at,
        "expires_at": clamped_expires_at,
        "ended_at": ended_int,
        "kind": "refused",
    }
    try:
        status, _resp, _active = request_with_failover(
            "POST",
            "/v1/hooks/session-mode/local-report",
            payload=body,
            extra_headers={"x-modelwarden-client": HOOK_CLIENT, "x-modelwarden-session": sid},
            timeout_seconds=LOCAL_REPORT_TIMEOUT_SECONDS,
            with_auth=True,
            env=env,
        )
        return status == 200
    except Exception:
        return False


def _format_utc_until(expires_at: float, now: float | None = None) -> str:
    now_ts = time.time() if now is None else float(now)
    dt = datetime.fromtimestamp(int(expires_at), tz=timezone.utc)
    if expires_at - now_ts > 86_400:
        return dt.strftime("%Y-%m-%d %H:%M UTC")
    return dt.strftime("%H:%M UTC")


def _format_duration_human(secs: int) -> str:
    if secs >= MODE_MAX_SECS:
        return "forever"
    if secs % 86_400 == 0:
        days = secs // 86_400
        return f"{days}d"
    if secs % 3600 == 0:
        hours = secs // 3600
        return f"{hours}h"
    if secs % 60 == 0:
        mins = secs // 60
        return f"{mins}m"
    return f"{secs}s"


def effective_offline_grant(
    session_id: str,
    env: Mapping[str, str] | None = None,
    *,
    now: float | None = None,
) -> dict[str, Any] | None:
    """Resolve whether an active Offline/disable grant applies to `session_id`.

    Checks in precedence order:
    1. Durable local owner-v2 session record (`session-mode-local/owner-v2/hermes/<hash>.json`).
    2. Durable local owner-v2 global record (e.g. set via `hermes mw disable 2h` before session start).
    3. Proxy-signed Ed25519 grant in `session-modes.json`.
    4. In-process / legacy persisted offline session map.
    """
    sid = _valid_session_id(session_id)
    if not sid:
        return None
    now_ts = time.time() if now is None else float(now)

    sess_rec = _read_owner_mode_record(sid, env)
    glob_rec = _read_owner_mode_record(GLOBAL_SESSION_KEY, env)

    # Report expired unreported local overrides once (best-effort) when encountered.
    for key, rec in ((sid, sess_rec), (GLOBAL_SESSION_KEY, glob_rec)):
        if rec is not None and rec.get("mode") == "offline" and float(rec["expires_at"]) <= now_ts:
            if not rec.get("reported_to_proxy"):
                if _report_local_override_best_effort(rec, ended_at=int(now_ts), env=env):
                    _write_owner_mode_record(
                        key,
                        "offline",
                        session_id=str(rec.get("session_id") or sid),
                        created_at=int(rec["created_at"]),
                        expires_at=int(rec["expires_at"]),
                        reported_to_proxy=True,
                        kind=str(rec.get("kind") or "local_fallback"),
                        env=env,
                    )

    # 1. Explicit local `on` overrides older grants; explicit local `offline` wins while unexpired.
    #    For `kind == "proxy_recorded"` mirrors, honor proxy-side revocation whenever the
    #    signed proxy ledger (`session-modes.json`) is present and no longer grants `offline`.
    if sess_rec is not None:
        if sess_rec["mode"] == "offline" and float(sess_rec["expires_at"]) > now_ts:
            if sess_rec.get("kind") == "proxy_recorded":
                ledger_dir = session_mode_dir(env)
                if ledger_dir is not None and (ledger_dir / "session-modes.json").exists():
                    signed_sess = read_signed_proxy_offline_grant(sid, env, now=now_ts)
                    if signed_sess is not None:
                        return signed_sess
                    # Proxy ledger exists and no longer lists this session as offline -> revoked.
                    sess_rec = None
                else:
                    return {
                        "expires_at": float(sess_rec["expires_at"]),
                        "authority": "proxy-recorded session override",
                        "kind": "proxy_recorded",
                    }
            else:
                return {
                    "expires_at": float(sess_rec["expires_at"]),
                    "authority": "local session override",
                    "kind": sess_rec.get("kind", "local_fallback"),
                }
        if sess_rec is not None and sess_rec["mode"] == "on":
            # Only a strictly newer global disable command (e.g. `hermes mw disable 2h` run later)
            # can supersede an earlier per-session `on`.
            if (
                glob_rec is not None
                and glob_rec["mode"] == "offline"
                and float(glob_rec["expires_at"]) > now_ts
                and float(glob_rec["created_at"]) > float(sess_rec["created_at"])
            ):
                return {
                    "expires_at": float(glob_rec["expires_at"]),
                    "authority": "local Hermes override",
                    "kind": glob_rec.get("kind", "local_fallback"),
                }
            return None

    # 2. Global local Hermes override (e.g. `hermes mw disable 2h` run from terminal or before turn 1).
    if glob_rec is not None and glob_rec["mode"] == "offline" and float(glob_rec["expires_at"]) > now_ts:
        return {
            "expires_at": float(glob_rec["expires_at"]),
            "authority": "local Hermes override",
            "kind": glob_rec.get("kind", "local_fallback"),
        }

    # 3. Signed proxy ledger (`session-modes.json` set via `/admin/sessions` or another process).
    signed = read_signed_proxy_offline_grant(sid, env, now=now_ts)
    if signed is not None:
        return signed

    # 4. In-process / legacy persisted map (used by `set_session_offline`).
    with _STATE_LOCK:
        exp = _OFFLINE_SESSIONS.get(sid)
        if exp is not None:
            if exp > now_ts:
                return {"expires_at": float(exp), "authority": "session offline grant"}
            _OFFLINE_SESSIONS.pop(sid, None)
        state = _load_persisted_state(env)
        persisted_exp = state["offline"].get(sid)
        if isinstance(persisted_exp, (int, float)) and persisted_exp > now_ts:
            _OFFLINE_SESSIONS[sid] = float(persisted_exp)
            return {"expires_at": float(persisted_exp), "authority": "session offline grant"}
    return None


def set_session_offline(
    session_id: str,
    expires_at: float | None,
    env: Mapping[str, str] | None = None,
) -> None:
    """Record or clear an Offline grant for a Hermes session."""
    sid = _valid_session_id(session_id)
    if not sid:
        return
    now = time.time()
    with _STATE_LOCK:
        if expires_at is not None and expires_at > now:
            _OFFLINE_SESSIONS[sid] = float(expires_at)
        else:
            _OFFLINE_SESSIONS.pop(sid, None)
        state = _load_persisted_state(env)
        offline = {
            k: v
            for k, v in state["offline"].items()
            if isinstance(k, str) and isinstance(v, (int, float)) and v > now
        }
        if expires_at is not None and expires_at > now:
            offline[sid] = float(expires_at)
        else:
            offline.pop(sid, None)
        state["offline"] = offline
        _save_persisted_state(state, env)


_LOCAL_SELF_STATE_RE = re.compile(
    r"(?:session-mode-local|session-modes\.json|session-mode-policy\.json|session-mode\.key|"
    r"self-protection-state\.json|dashboard-auth|standing-grants|session-judge-instructions\.json|"
    r"/v1/hooks/session-|/admin/json_api/session-modes|"
    r"\b(?:mw-proxy|modelwarden)\s+(?:session|approve|deny|--move-discovery-pin)\b)",
    re.IGNORECASE,
)


def _touches_protected_self_state(args: Any) -> bool:
    if args is None:
        return False
    try:
        text = args if isinstance(args, str) else json.dumps(args)
        return isinstance(text, str) and bool(_LOCAL_SELF_STATE_RE.search(text))
    except Exception:
        return False


def is_session_offline(session_id: str, env: Mapping[str, str] | None = None) -> bool:
    """Return True if an unexpired Offline/disable grant is active for `session_id`."""
    return effective_offline_grant(session_id, env) is not None


def queue_notice(session_id: str, notice: str, env: Mapping[str, str] | None = None) -> None:
    """Queue a ModelWarden notice (e.g. JIT ADR briefing) for the next `pre_llm_call`."""
    cleaned = notice.strip()
    if not cleaned:
        return
    key = _valid_session_id(session_id) or "_default"
    with _STATE_LOCK:
        bucket = _PENDING_NOTICES.setdefault(key, [])
        if cleaned not in bucket:
            bucket.append(cleaned)
            if len(bucket) > MAX_PENDING_NOTICES_PER_SESSION:
                del bucket[:-MAX_PENDING_NOTICES_PER_SESSION]
        state = _load_persisted_state(env)
        notices_map = state["notices"]
        existing = notices_map.get(key)
        persisted = [item for item in existing if isinstance(item, str)] if isinstance(existing, list) else []
        if cleaned not in persisted:
            persisted.append(cleaned)
            if len(persisted) > MAX_PENDING_NOTICES_PER_SESSION:
                persisted = persisted[-MAX_PENDING_NOTICES_PER_SESSION:]
            notices_map[key] = persisted
            _save_persisted_state(state, env)


def drain_notices(session_id: str, env: Mapping[str, str] | None = None) -> list[str]:
    """Return and clear all queued notices for `session_id`."""
    key = _valid_session_id(session_id) or "_default"
    collected: list[str] = []
    with _STATE_LOCK:
        for item in _PENDING_NOTICES.pop(key, []):
            if item not in collected:
                collected.append(item)
        state = _load_persisted_state(env)
        persisted = state["notices"].pop(key, None)
        if isinstance(persisted, list):
            for item in persisted:
                if isinstance(item, str) and item.strip() and item.strip() not in collected:
                    collected.append(item.strip())
            _save_persisted_state(state, env)
    return collected


def canonicalize_tool_call(tool_name: str, args: Any) -> tuple[str, dict[str, Any], bool]:
    """Map Hermes tool names/arguments to ModelWarden's canonical tool schema.

    Returns `(canonical_name, canonical_input, tool_unmapped)`.
    """
    raw_name = str(tool_name or "").strip()
    raw_args: dict[str, Any] = dict(args) if isinstance(args, Mapping) else {}

    if raw_name == "terminal":
        cmd = raw_args.get("command")
        if isinstance(cmd, str) and cmd.strip():
            return "Bash", dict(raw_args), False
        return "Bash", dict(raw_args), True

    if raw_name == "read_file":
        mapped = dict(raw_args)
        path_val = mapped.get("file_path") or mapped.get("path")
        if isinstance(path_val, str) and path_val.strip():
            mapped["file_path"] = path_val
            return "Read", mapped, False
        return "Read", mapped, True

    if raw_name == "write_file":
        mapped = dict(raw_args)
        path_val = mapped.get("file_path") or mapped.get("path")
        if isinstance(path_val, str) and path_val.strip() and isinstance(mapped.get("content"), str):
            mapped["file_path"] = path_val
            return "Write", mapped, False
        return "Write", mapped, True

    if raw_name == "patch":
        mapped = dict(raw_args)
        path_val = mapped.get("file_path") or mapped.get("path")
        if isinstance(path_val, str) and path_val.strip():
            mapped["file_path"] = path_val
            return "Edit", mapped, False
        if isinstance(mapped.get("patch"), str) and mapped["patch"].strip():
            return "Edit", mapped, False
        return "Edit", mapped, True

    if raw_name == "search_files":
        mapped = dict(raw_args)
        target = str(mapped.get("target") or "content").strip().lower()
        if "file_glob" in mapped and "glob" not in mapped:
            mapped["glob"] = mapped["file_glob"]
        if target in ("files", "find"):
            return "Glob", mapped, False
        return "Grep", mapped, False

    if raw_name == "web_search":
        return "WebSearch", dict(raw_args), not isinstance(raw_args.get("query"), str)

    if raw_name == "web_extract":
        mapped = dict(raw_args)
        urls = mapped.get("urls")
        if isinstance(urls, list) and urls and isinstance(urls[0], str):
            mapped.setdefault("url", urls[0])
            return "WebFetch", mapped, False
        if isinstance(mapped.get("url"), str) and mapped["url"].strip():
            return "WebFetch", mapped, False
        return "WebFetch", mapped, True

    # MCP tools (Hermes uses `mcp_<server>_<tool>` or `mcp__<server>__<tool>`): preserve verbatim.
    if raw_name.startswith("mcp_") or raw_name.startswith("mcp__"):
        return raw_name, dict(raw_args), False

    if raw_name in _CANONICAL_TOOLS:
        return raw_name, dict(raw_args), False

    # Unknown / side-effect Hermes tool (`execute_code`, `delegate_task`, `browser_*`, etc.):
    # preserve name & args and mark `tool_unmapped=True` so ModelWarden routes to Judge review.
    return raw_name, dict(raw_args), True


def _correlation_headers(env: Mapping[str, str]) -> dict[str, str]:
    mapping = (
        ("MODELWARDEN_RUN_ID", "X-ModelWarden-Run-Id"),
        ("MODELWARDEN_AGENT_LABEL", "X-ModelWarden-Agent-Label"),
        ("MODELWARDEN_PARENT_SESSION", "X-ModelWarden-Parent-Session"),
        ("MODELWARDEN_TERMINAL_ID", "X-ModelWarden-Terminal-Id"),
        ("MODELWARDEN_TERMINAL_GENERATION", "X-ModelWarden-Terminal-Generation"),
        ("MODELWARDEN_CLIENT_PID", "X-ModelWarden-Client-Pid"),
    )
    out: dict[str, str] = {}
    for env_key, hdr_name in mapping:
        val = _display_header(env.get(env_key))
        if val:
            out[hdr_name] = val
    return out


_FAILOVER_ERRNOS = frozenset(
    code
    for code in (
        getattr(errno, "ECONNREFUSED", None),
        getattr(errno, "EHOSTUNREACH", None),
        getattr(errno, "ENETUNREACH", None),
        getattr(errno, "ETIMEDOUT", None),
        getattr(errno, "ECONNRESET", None),
        getattr(errno, "ECONNABORTED", None),
    )
    if code is not None
)


def is_failover_eligible_error(error: BaseException, *, response_received: bool = False) -> bool:
    if response_received or isinstance(error, (HookError, DestinationError, KeyResolutionError, ssl.SSLError)):
        return False
    if isinstance(
        error,
        (
            ConnectionRefusedError,
            ConnectionResetError,
            ConnectionAbortedError,
            TimeoutError,
            socket.timeout,
            http.client.RemoteDisconnected,
        ),
    ):
        return True
    if isinstance(error, OSError) and error.errno in _FAILOVER_ERRNOS:
        return True
    return False


def _has_valid_modelwarden_body(body: bytes) -> bool:
    if not body:
        return False
    try:
        parsed = json.loads(body.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return False
    if not isinstance(parsed, dict):
        return False
    if parsed.get("decision") in ("allow", "deny", "ask", "none"):
        return True
    if parsed.get("answer") in ("allow", "deny", "wait", "queued"):
        return True
    if isinstance(parsed.get("ok"), bool):
        return True
    return False


def is_failover_eligible_response(status: int, body: bytes) -> bool:
    if status not in FAILOVER_HTTP_STATUSES:
        return False
    return not _has_valid_modelwarden_body(body)


def _build_ssl_context(ca_cert: str | None) -> ssl.SSLContext:
    if not ca_cert or not ca_cert.strip():
        return ssl.create_default_context()
    spec = ca_cert.strip()
    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.check_hostname = True
        if spec.startswith("-----") and "CERTIFICATE" in spec:
            if len(spec.encode("utf-8")) > CA_CERT_MAX_BYTES:
                raise HookError("CA certificate exceeds size limit")
            ctx.load_verify_locations(cadata=spec)
            return ctx
        pem = _read_owned_file(Path(spec).expanduser(), CA_CERT_MAX_BYTES, private=False)
        ctx.load_verify_locations(cadata=pem)
        return ctx
    except HookError:
        raise
    except (ssl.SSLError, OSError, ValueError) as exc:
        raise HookError(f"CA certificate could not be loaded ({exc})") from exc


def _http_request_once(
    base_url: str,
    method: str,
    path: str,
    *,
    body_bytes: bytes | None,
    headers: Mapping[str, str],
    timeout_seconds: float,
    connect_timeout_seconds: float | None = None,
    ca_cert: str | None = None,
    max_response_bytes: int = MAX_RESPONSE_BYTES,
    state_out: dict[str, bool] | None = None,
) -> tuple[int, bytes]:
    parts = urlsplit(base_url)
    scheme = parts.scheme.lower()
    host = parts.hostname
    if not host:
        raise DestinationError("proxy endpoint has no hostname")
    port = parts.port or (443 if scheme == "https" else 80)
    prefix = parts.path.rstrip("/")
    full_path = f"{prefix}{path}" if prefix else path

    conn_timeout = min(connect_timeout_seconds, timeout_seconds) if connect_timeout_seconds else timeout_seconds
    conn: http.client.HTTPConnection
    if scheme == "https":
        ctx = _build_ssl_context(ca_cert)
        conn = http.client.HTTPSConnection(host, port, timeout=conn_timeout, context=ctx)
    else:
        conn = http.client.HTTPConnection(host, port, timeout=conn_timeout)

    try:
        conn.connect()
        if conn.sock is not None:
            conn.sock.settimeout(timeout_seconds)
        conn.request(method, full_path, body=body_bytes, headers=dict(headers))
        resp = conn.getresponse()
        if state_out is not None:
            state_out["response_received"] = True
        raw = resp.read(max_response_bytes + 1)
        if len(raw) > max_response_bytes:
            raise HookError("ModelWarden response exceeded byte limit")
        return resp.status, raw
    finally:
        try:
            conn.close()
        except Exception:
            pass


def request_with_failover(
    method: str,
    path: str,
    *,
    payload: Mapping[str, Any] | None = None,
    extra_headers: Mapping[str, str] | None = None,
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
    deadline: float | None = None,
    with_auth: bool = True,
    session_id: str = "",
    max_response_bytes: int = MAX_RESPONSE_BYTES,
    env: Mapping[str, str] | None = None,
) -> tuple[int, dict[str, Any] | None, str]:
    """Send an HTTP request across resolved ModelWarden endpoints with failover & cooldown."""
    environ = env if env is not None else os.environ
    settings = read_plugin_settings(environ)
    connect_timeout = _resolve_connect_timeout_seconds(environ, settings)
    cooldown_ms = _resolve_failover_cooldown_ms(environ, settings)
    endpoints = resolve_endpoints(environ, session_id=session_id)
    body_bytes = (
        json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        if payload is not None
        else None
    )
    corr_headers = _correlation_headers(environ)
    effective_deadline = (
        float(deadline)
        if deadline is not None
        else (time.monotonic() + float(timeout_seconds) if timeout_seconds and timeout_seconds > 0 else None)
    )

    last_error: Exception | None = None
    last_status: int | None = None
    last_body: dict[str, Any] | None = None
    last_base: str = endpoints[0]["base_url"]

    for ep in endpoints:
        base_url = ep["base_url"]
        last_base = base_url
        if effective_deadline is not None:
            remaining = effective_deadline - time.monotonic()
            if remaining <= 0:
                if last_status is not None or last_error is not None:
                    break
                raise HookError(f"{display_base_url(base_url)} unreachable (deadline exceeded)")
            attempt_timeout = min(float(timeout_seconds), remaining)
        else:
            attempt_timeout = float(timeout_seconds)

        headers: dict[str, str] = {
            "Accept": "application/json",
            "x-modelwarden-client": HOOK_CLIENT,
            "x-modelwarden-client-version": PLUGIN_VERSION,
        }
        headers.update(corr_headers)
        if body_bytes is not None:
            headers["Content-Type"] = "application/json"
        if extra_headers:
            for k, v in extra_headers.items():
                if isinstance(k, str) and isinstance(v, str) and v:
                    headers[k] = v

        key_source = "none"
        if with_auth:
            key, key_source = resolve_client_key(ep, environ, helper_timeout_seconds=attempt_timeout)
            if key:
                headers["Authorization"] = f"Bearer {key}"

        req_state = {"response_received": False}
        try:
            status, raw = _http_request_once(
                base_url,
                method,
                path,
                body_bytes=body_bytes,
                headers=headers,
                timeout_seconds=attempt_timeout,
                connect_timeout_seconds=connect_timeout,
                ca_cert=ep.get("ca_cert"),
                max_response_bytes=max_response_bytes,
                state_out=req_state,
            )
            # Single retry on 401 when using a dynamic key helper.
            if status == 401 and with_auth and key_source == "MODELWARDEN_CLIENT_KEY_HELPER":
                retry_timeout = attempt_timeout
                if effective_deadline is not None:
                    retry_remaining = effective_deadline - time.monotonic()
                    if retry_remaining <= 0:
                        retry_timeout = 0.0
                    else:
                        retry_timeout = min(float(timeout_seconds), retry_remaining)
                if retry_timeout > 0:
                    refreshed_key, _ = resolve_client_key(
                        ep,
                        environ,
                        force_refresh_helper=True,
                        helper_timeout_seconds=retry_timeout,
                    )
                    if refreshed_key:
                        if effective_deadline is not None:
                            retry_remaining = effective_deadline - time.monotonic()
                            if retry_remaining <= 0:
                                raise HookError(f"{display_base_url(base_url)} unreachable (deadline exceeded)")
                            retry_timeout = min(float(timeout_seconds), retry_remaining)
                        headers["Authorization"] = f"Bearer {refreshed_key}"
                        req_state["response_received"] = False
                        status, raw = _http_request_once(
                            base_url,
                            method,
                            path,
                            body_bytes=body_bytes,
                            headers=headers,
                            timeout_seconds=retry_timeout,
                            connect_timeout_seconds=connect_timeout,
                            ca_cert=ep.get("ca_cert"),
                            max_response_bytes=max_response_bytes,
                            state_out=req_state,
                        )
        except (OSError, http.client.HTTPException, TimeoutError) as exc:
            if len(endpoints) > 1 and is_failover_eligible_error(
                exc, response_received=req_state["response_received"]
            ):
                mark_endpoint_unhealthy(base_url, environ, cooldown_ms=cooldown_ms)
                last_error = exc
                continue
            raise HookError(f"{display_base_url(base_url)} unreachable ({exc})") from exc

        parsed: dict[str, Any] | None = None
        if raw:
            try:
                decoded = json.loads(raw.decode("utf-8"))
                if isinstance(decoded, dict):
                    parsed = decoded
            except (UnicodeDecodeError, ValueError):
                parsed = None

        if len(endpoints) > 1 and is_failover_eligible_response(status, raw):
            mark_endpoint_unhealthy(base_url, environ, cooldown_ms=cooldown_ms)
            last_status = status
            last_body = parsed
            continue

        if len(endpoints) > 1 and (status == 200 or _has_valid_modelwarden_body(raw)):
            clear_endpoint_unhealthy(base_url, environ)

        return status, parsed, base_url

    if last_status is not None:
        return last_status, last_body, last_base
    if last_error is not None:
        raise HookError(f"{display_base_url(last_base)} unreachable ({last_error})") from last_error
    raise HookError(f"{display_base_url(last_base)} unreachable")


def _format_audit_link(details: Any, active_base_url: str) -> str | None:
    if not isinstance(details, Mapping):
        return None
    audit_url = details.get("audit_url")
    if isinstance(audit_url, str) and AUDIT_URL_RE.match(audit_url):
        return f"{display_base_url(active_base_url)}{audit_url}"
    return None


def _format_verdict_reason(verdict: Mapping[str, Any], default: str = "ModelWarden safety policy") -> str:
    stated = verdict.get("reason")
    base = _bounded(stated) if isinstance(stated, str) and stated.strip() else default
    if base.startswith("ModelWarden:"):
        base = base[len("ModelWarden:") :].strip()
    details = verdict.get("details")
    if isinstance(details, Mapping):
        extras: list[str] = []
        rule = details.get("rule")
        if isinstance(rule, str) and rule.strip():
            extras.append(f"rule={_bounded(rule, 120)}")
        reasoning = details.get("reasoning")
        if isinstance(reasoning, str) and reasoning.strip() and reasoning.strip() not in base:
            extras.append(_bounded(reasoning, 300))
        if extras:
            return f"{base} ({'; '.join(extras)})"
    return base


def _block_response(message: str) -> dict[str, str]:
    return {"action": "block", "message": message}


def _remember_session(session_id: str) -> None:
    global _LAST_SESSION_ID
    sid = _valid_session_id(session_id)
    if sid:
        with _STATE_LOCK:
            _LAST_SESSION_ID = sid


def _effective_session_id(
    session_id: str = "",
    task_id: str = "",
    env: Mapping[str, str] | None = None,
) -> str:
    environ = env if env is not None else os.environ
    for candidate in (
        session_id,
        environ.get("HERMES_SESSION_ID", ""),
        environ.get("MODELWARDEN_SESSION_ID", ""),
    ):
        valid = _valid_session_id(candidate)
        if valid:
            return valid
    # Hermes `tool_executor.py` invokes `pre_tool_call` with `task_id=effective_task_id`
    # (a per-turn UUID) and empty `session_id`, whereas `pre_llm_call` always supplies
    # `agent.session_id`. Prefer the active session captured from `pre_llm_call` so
    # session modes and queued ADR notices correlate across turns.
    with _STATE_LOCK:
        if _LAST_SESSION_ID:
            return _LAST_SESSION_ID
    valid_task = _valid_session_id(task_id)
    if valid_task:
        return valid_task
    return "hermes-default"


def _resolve_fail_open(env: Mapping[str, str]) -> bool:
    if (env.get("MODELWARDEN_FAIL_OPEN") or "").strip() != "":
        return _env_truthy(env, "MODELWARDEN_FAIL_OPEN")
    settings = read_plugin_settings(env)
    return settings.get("fail_open") is True or settings.get("failOpen") is True


def _resolve_hold_secs(env: Mapping[str, str]) -> int | None:
    raw = (env.get("MODELWARDEN_HOLD_SECS") or "").strip()
    if not raw:
        settings = read_plugin_settings(env)
        val = settings.get("hold_secs") or settings.get("holdSecs")
        raw = str(val) if val is not None else ""
    if not raw:
        return None
    try:
        parsed = int(raw)
    except ValueError:
        return None
    if parsed <= 0:
        return None
    return max(HOLD_SECS_MIN, min(HOLD_SECS_MAX, parsed))


def _resolve_stop_timeout_seconds(env: Mapping[str, str]) -> float:
    raw = (env.get("MODELWARDEN_STOP_TIMEOUT_MS") or "").strip()
    try:
        ms = int(float(raw)) if raw else STOP_TIMEOUT_DEFAULT_MS
        if 100 <= ms <= 120_000:
            return ms / 1000.0
    except ValueError:
        pass
    return STOP_TIMEOUT_DEFAULT_MS / 1000.0


def _resolve_timeout_seconds(env: Mapping[str, str], *, active_base: str = "") -> float:
    raw = (env.get("MODELWARDEN_TIMEOUT_SECONDS") or "").strip()
    if raw:
        try:
            val = float(raw)
            if 0.2 <= val <= MAX_HOOK_TIMEOUT_SECONDS:
                return val
        except ValueError:
            pass
    base_wait = DEFAULT_FAIL_OPEN_TIMEOUT_SECONDS if _resolve_fail_open(env) else DEFAULT_TIMEOUT_SECONDS
    with _STATE_LOCK:
        budget_ms = _LAST_HOOK_BUDGET_MS.get(active_base) if active_base else None
    if isinstance(budget_ms, int) and budget_ms > DEFAULT_HOOK_BUDGET_MS:
        extra = (budget_ms - DEFAULT_HOOK_BUDGET_MS) / 1000.0
        return min(MAX_HOOK_TIMEOUT_SECONDS, base_wait + extra)
    return base_wait


def _truncate_utf8_bytes(text: str, max_bytes: int) -> str:
    raw = text.encode("utf-8", errors="ignore")
    if len(raw) <= max_bytes:
        return text
    return raw[:max_bytes].decode("utf-8", errors="ignore")


def _context_opted_out(env: Mapping[str, str]) -> bool:
    return _env_truthy(env, "MODELWARDEN_NO_CONTEXT") or _env_falsy(env, "MODELWARDEN_SEND_CONTEXT")


def _should_send_live_prompt(env: Mapping[str, str]) -> bool:
    if _context_opted_out(env):
        return False
    if _env_falsy(env, "MODELWARDEN_LIVE_PROMPT"):
        return False
    if _env_truthy(env, "MODELWARDEN_LIVE_PROMPT"):
        return True
    return read_discovery(env).get("live_prompt_ping") is True


def _report_live_prompt_best_effort(
    session_id: str,
    prompt: str,
    *,
    cwd: str = "",
    env: Mapping[str, str] | None = None,
) -> None:
    environ = env if env is not None else os.environ
    if not prompt.strip() or not _should_send_live_prompt(environ):
        return
    if is_session_offline(session_id, environ):
        return
    body: dict[str, Any] = {
        "client": HOOK_CLIENT,
        "session_id": session_id,
        "prompt": _truncate_utf8_bytes(prompt.strip(), LIVE_PROMPT_MAX_BYTES),
    }
    if cwd:
        body["cwd"] = cwd
    host = _machine_host(environ)
    if host:
        body["host"] = host
    try:
        request_with_failover(
            "POST",
            "/v1/hooks/live-prompt",
            payload=body,
            extra_headers={"x-modelwarden-client": HOOK_CLIENT, "x-modelwarden-session": session_id},
            timeout_seconds=LIVE_PROMPT_TIMEOUT_SECONDS,
            with_auth=True,
            session_id=session_id,
            env=environ,
        )
    except Exception:
        pass


def _remember_output_redaction(session_id: str, active_base: str, capability: Any) -> None:
    with _STATE_LOCK:
        if not isinstance(capability, Mapping):
            _OUTPUT_REDACTION.pop(session_id, None)
            return
        mode = str(capability.get("mode") or "").strip().lower()
        fail_policy = str(capability.get("fail_policy") or "fail_closed").strip().lower()
        if mode not in ("redact", "block"):
            _OUTPUT_REDACTION.pop(session_id, None)
            return
        _OUTPUT_REDACTION[session_id] = {
            "mode": mode,
            "fail_policy": "fail_open" if fail_policy == "fail_open" else "fail_closed",
            "origin": normalize_base_url(active_base),
        }


def _lookup_output_redaction(session_id: str) -> dict[str, str] | None:
    with _STATE_LOCK:
        val = _OUTPUT_REDACTION.get(session_id)
        return dict(val) if val is not None else None


def parse_mode_duration(text: str) -> tuple[int | None, str | None]:
    """Parse duration such as `30m`, `2h`, `4hours`, `1.5h`, `for 3 hours`, `7d`, or `forever`; empty defaults to 2h."""
    raw = (text or "").strip()
    if raw:
        raw = re.sub(r"^for\s+", "", raw, flags=re.IGNORECASE).strip()
    if not raw:
        return MODE_DEFAULT_SECS, None
    if re.fullmatch(r"(?:forever|indefinite|indefinitely|permanent|unlimited)", raw, re.IGNORECASE):
        return MODE_MAX_SECS, None
    match = re.fullmatch(
        r"(\d+(?:\.\d+)?)\s*(m|min|mins|minute|minutes|h|hr|hrs|hour|hours|d|day|days|w|wk|wks|week|weeks|y|yr|yrs|year|years)",
        raw,
        re.IGNORECASE,
    )
    if not match:
        return None, f'"{raw[:40]}" is not a duration; use for example 30m, 2h, 4hours, 7d or forever'
    amount = float(match.group(1))
    unit_secs = MODE_UNIT_SECS[match.group(2)[0].lower()]
    secs = int(round(amount * unit_secs))
    if secs > MODE_MAX_SECS:
        return None, "duration is too large; use up to 1000y or forever"
    if secs < MODE_MIN_SECS:
        return None, "a mode must last at least 1 minute"
    return secs, None


def parse_judge_directive(text: str) -> tuple[dict[str, str] | None, str | None]:
    """Parse arguments to `/modelwarden-append-extra-judge-instructions`."""
    trimmed = (text or "").strip()
    if not trimmed or re.fullmatch(r"show", trimmed, re.IGNORECASE):
        return {"action": "get"}, None
    if re.fullmatch(r"clear|off|reset|none", trimmed, re.IGNORECASE):
        return {"action": "clear"}, None
    if re.fullmatch(r"\+|add", trimmed, re.IGNORECASE):
        return None, JUDGE_USAGE
    add_match = re.match(r"^(?:\+|add)\s+([\s\S]+)\Z", trimmed, re.IGNORECASE)
    if add_match:
        instructions = add_match.group(1).strip()
        if not instructions:
            return None, JUDGE_USAGE
        return {"action": "add", "instructions": instructions}, None
    return {"action": "set", "instructions": trimmed}, None


def _normalize_command_name(raw_cmd: str) -> str:
    cmd = raw_cmd.lower().strip().lstrip("/").replace("_", "-")
    if cmd.startswith("modelwarden-"):
        cmd = cmd[len("modelwarden-") :]
    elif cmd.startswith("mw-"):
        cmd = cmd[len("mw-") :]
    if cmd in ("disable",):
        return "offline"
    if cmd in ("disable-all", "offline-all"):
        return "offline-all"
    if cmd in ("enable",):
        return "on"
    if cmd in ("enable-all", "on-all"):
        return "on-all"
    if cmd == "judge":
        return "append-extra-judge-instructions"
    return cmd


def parse_slash_directive(text: Any) -> tuple[str, str] | None:
    """Detect a standalone user ModelWarden directive (slash or shorthand `mw disable 2h`).

    Returns `(canonical_command, args)` or `None`.
    Strictly requires a standalone directive (never matches prose or multi-line session modes).
    """
    if not isinstance(text, str):
        return None
    stripped = text.strip()
    if not stripped:
        return None
    match = _SLASH_DIRECTIVE_RE.match(stripped)
    if not match:
        return None
    raw_cmd = next((g for g in match.groups()[:-1] if g), "")
    cmd = _normalize_command_name(raw_cmd)
    args = (match.groups()[-1] or "").strip()
    if cmd not in ("append-extra-judge-instructions", "goal") and ("\n" in stripped or "\r" in stripped):
        return None
    return cmd, args


parse_user_directive = parse_slash_directive


STEALTH_MODE_TIP = (
    "Tip: Commands typed in chat can stay visible to the agent in its session history. "
    "To switch modes invisibly, run `mw sessions` in a separate terminal (hide this tip with `mw tips off`)."
)


def _stealth_tip_suffix(env: Mapping[str, str] | None = None) -> str:
    try:
        ledger_dir = _ledger_dir(env)
        if ledger_dir is not None:
            raw = _read_owned_file(ledger_dir / "session-mode-local" / "operator-prefs.json", 4096, private=True)
            if raw:
                doc = json.loads(raw)
                if isinstance(doc, Mapping) and doc.get("hide_stealth_tip") is True:
                    return ""
    except Exception:
        pass
    return f"\n\n{STEALTH_MODE_TIP}"


def handle_slash_directive(
    command: str,
    args: str = "",
    *,
    session_id: str = "",
    env: Mapping[str, str] | None = None,
    origin: str = "user_prompt_submit",
    apply_global: bool = False,
) -> tuple[bool, str]:
    """Execute a ModelWarden directive (`mw disable <xhours>`, `/modelwarden-*`, etc.)."""
    environ = env if env is not None else os.environ
    sid = _effective_session_id(session_id, env=environ)
    clean_cmd = command.lower().strip().lstrip("/").replace("_", "-")
    clean_args = (args or "").strip()

    if clean_cmd in ("mw", "modelwarden"):
        if not clean_args:
            return False, MW_USAGE
        parts = clean_args.split(None, 1)
        clean_cmd = parts[0].lower().replace("_", "-")
        clean_args = parts[1].strip() if len(parts) > 1 else ""

    cmd = _normalize_command_name(clean_cmd)
    if cmd == "offline-all":
        cmd = "offline"
        apply_global = True
    elif cmd == "on-all":
        cmd = "on"
        apply_global = True
    elif cmd == "offline":
        m_all = re.match(r"^(?:--all|all)(?:\s+(.*))?\Z", clean_args, re.IGNORECASE)
        if m_all:
            apply_global = True
            clean_args = (m_all.group(1) or "").strip()
    elif cmd == "on":
        if re.fullmatch(r"--all|all", clean_args, re.IGNORECASE):
            apply_global = True
            clean_args = ""

    effective_origin = origin if origin in ("user_prompt_submit", "hermes_command") else "user_prompt_submit"

    extra_headers = {
        "x-modelwarden-client": HOOK_CLIENT,
        "x-modelwarden-session": sid,
    }

    if cmd == "refresh":
        if clean_args:
            return False, "ModelWarden: /mw refresh (/modelwarden-refresh) takes no arguments."
        try:
            status, body, active = request_with_failover(
                "GET",
                "/v1/models",
                extra_headers=extra_headers,
                timeout_seconds=MODELS_TIMEOUT_SECONDS,
                with_auth=True,
                session_id=sid,
                max_response_bytes=MAX_MODELS_RESPONSE_BYTES,
                env=environ,
            )
        except HookError as exc:
            return False, f"ModelWarden refresh failed: {exc}."
        if status != 200 or not isinstance(body, Mapping) or not isinstance(body.get("data"), list):
            return False, f"ModelWarden refresh failed: proxy returned HTTP {status}."
        ids = [
            item["id"].strip()
            for item in body["data"]
            if isinstance(item, Mapping) and isinstance(item.get("id"), str) and item["id"].strip()
        ]
        with _STATE_LOCK:
            _LAST_MODELS[:] = ids
            global _LAST_MODELS_REFRESHED_AT
            _LAST_MODELS_REFRESHED_AT = time.time()
        preview = ", ".join(ids[:6]) + (f", … (+{len(ids) - 6} more)" if len(ids) > 6 else "")
        return True, (
            f"ModelWarden catalog refreshed from {display_base_url(active)}: "
            f"{len(ids)} route(s){': ' + preview if preview else ''}."
        )

    if cmd == "goal":
        trimmed_goal = clean_args.strip()
        if not trimmed_goal:
            return False, "ModelWarden: usage: /mw goal <goal text | clear>."
        is_clear = bool(re.fullmatch(r"clear|off|reset|none", trimmed_goal, re.IGNORECASE))
        body: dict[str, Any] = {
            "client": HOOK_CLIENT,
            "session_id": sid,
            "action": "clear" if is_clear else "set",
            "origin": effective_origin,
        }
        if not is_clear:
            body["goal"] = trimmed_goal
        try:
            status, answer, _active = request_with_failover(
                "POST",
                "/v1/hooks/session-goal",
                payload=body,
                extra_headers=extra_headers,
                timeout_seconds=SESSION_GOAL_TIMEOUT_SECONDS,
                with_auth=True,
                session_id=sid,
                env=environ,
            )
        except HookError as exc:
            return False, f"ModelWarden: {exc}, so the session goal was not updated."
        if status == 200 and isinstance(answer, Mapping) and answer.get("ok") is True:
            msg = answer.get("message")
            return True, msg if isinstance(msg, str) and msg.strip() else (
                "ModelWarden: session goal cleared." if is_clear else "ModelWarden: session goal pinned."
            )
        why = (
            answer.get("error")
            if isinstance(answer, Mapping) and isinstance(answer.get("error"), str) and answer["error"].strip()
            else f"HTTP {status}"
        )
        return False, f"ModelWarden did not update session goal: {why}."

    if cmd == "status":
        if clean_args:
            return False, "ModelWarden: /mw status (/modelwarden-status) takes no arguments."
        endpoints = resolve_endpoints(environ, session_id=sid)
        active = endpoints[0]["base_url"]
        reach = "does not answer"
        try:
            status, _body, active = request_with_failover(
                "GET",
                "/health",
                extra_headers=extra_headers,
                timeout_seconds=HEALTH_TIMEOUT_SECONDS,
                with_auth=False,
                session_id=sid,
                env=environ,
            )
            reach = "answers" if status == 200 else f"answers with HTTP {status}"
        except HookError:
            pass
        try:
            _, key_source = resolve_client_key(endpoints[0], environ)
        except KeyResolutionError as exc:
            key_source = f"error ({exc})"
        grant = effective_offline_grant(sid, environ)
        if grant is not None:
            until_str = _format_utc_until(float(grant["expires_at"]))
            offline_desc = f"active until {until_str} ({grant.get('authority', 'local')})"
        else:
            offline_desc = "off"
        fail_policy = "allow (fail-open)" if _resolve_fail_open(environ) else "block (fail-closed)"
        with _STATE_LOCK:
            route_count = len(_LAST_MODELS)
        redaction_policy = _lookup_output_redaction(sid)
        redaction_desc = (
            f"{redaction_policy['mode']} ({redaction_policy['fail_policy']})"
            if redaction_policy
            else "off / negotiated on first tool call"
        )
        return True, "\n".join(
            [
                "ModelWarden status",
                f"plugin: hermes/{PLUGIN_VERSION}",
                f"proxy: {reach} ({display_base_url(active)})",
                f"client key: {key_source}",
                f"if unreachable: {fail_policy}",
                f"session offline mode: {offline_desc}",
                f"output redaction: {redaction_desc}",
                f"cached routes: {route_count} (run '/mw refresh' to update)",
                "commands: mw disable 2h | mw disable all 2h | mw enable | mw status | /mw refresh | /mw audit 2h | /mw heuristics-only 2h | /mw goal <text|clear> | /mw judge <...>",
            ]
        )

    if cmd == "append-extra-judge-instructions":
        directive, err = parse_judge_directive(clean_args)
        if err is not None or directive is None:
            return False, err or JUDGE_USAGE
        body: dict[str, Any] = {
            "client": HOOK_CLIENT,
            "session_id": sid,
            "action": directive["action"],
            "origin": effective_origin,
        }
        if "instructions" in directive:
            body["instructions"] = directive["instructions"]
        try:
            status, answer, _active = request_with_failover(
                "POST",
                "/v1/hooks/session-judge-instructions",
                payload=body,
                extra_headers=extra_headers,
                timeout_seconds=SESSION_MODE_TIMEOUT_SECONDS,
                with_auth=True,
                env=environ,
            )
        except HookError as exc:
            return False, f"ModelWarden: {exc}, so judge instructions were not changed."

        if status == 200 and isinstance(answer, Mapping) and answer.get("ok") is True:
            msg = answer.get("message")
            return True, msg if isinstance(msg, str) and msg.strip() else "ModelWarden: judge instructions updated."
        if status == 401:
            return False, (
                "ModelWarden rejected the client key (HTTP 401), so judge instructions were not changed; "
                "check client.json, MODELWARDEN_API_KEY, or MODELWARDEN_CLIENT_KEY_HELPER."
            )
        why = (
            answer.get("error")
            if isinstance(answer, Mapping) and isinstance(answer.get("error"), str) and answer["error"].strip()
            else f"HTTP {status}"
        )
        return False, f"ModelWarden did not update judge instructions: {why}."

    if cmd == "offline":
        duration_secs, err = parse_mode_duration(clean_args)
        if err is not None or duration_secs is None:
            return False, f"ModelWarden: {err}. Nothing changed."
        now_int = int(time.time())
        exp_int = now_int + int(duration_secs)
        human_dur = _format_duration_human(int(duration_secs))

        body = {
            "client": HOOK_CLIENT,
            "session_id": sid,
            "mode": "offline",
            "duration_secs": int(duration_secs),
            "origin": effective_origin,
            "plugin_offline": 1,
        }
        proxy_note = ""
        try:
            status, answer, _active = request_with_failover(
                "POST",
                "/v1/hooks/session-mode",
                payload=body,
                extra_headers=extra_headers,
                timeout_seconds=OFFLINE_PROXY_NOTIFY_TIMEOUT_SECONDS,
                with_auth=True,
                session_id=sid,
                env=environ,
            )
            if status == 200 and isinstance(answer, Mapping) and answer.get("ok") is True:
                raw_exp = answer.get("expires_at")
                synced_exp = (
                    int(raw_exp)
                    if isinstance(raw_exp, (int, float)) and raw_exp > time.time()
                    else exp_int
                )
                _write_owner_mode_record(
                    sid,
                    "offline",
                    session_id=sid,
                    created_at=now_int,
                    expires_at=synced_exp,
                    reported_to_proxy=True,
                    kind="proxy_recorded",
                    env=environ,
                )
                if apply_global:
                    _write_owner_mode_record(
                        GLOBAL_SESSION_KEY,
                        "offline",
                        session_id=sid,
                        created_at=now_int,
                        expires_at=synced_exp,
                        reported_to_proxy=True,
                        kind="proxy_recorded",
                        env=environ,
                    )
                set_session_offline(sid, float(synced_exp), environ)
                msg = answer.get("message")
                if isinstance(msg, str) and msg.strip():
                    return True, msg
                return True, (
                    f"ModelWarden disabled (Offline mode) for this Hermes session until "
                    f"{_format_utc_until(synced_exp, now_int)} ({human_dur}). "
                    "The proxy recorded this transition. Re-enable anytime with 'mw enable' or '/mw enable'."
                    f"{_stealth_tip_suffix(environ)}"
                )
            why = (
                answer.get("error")
                if isinstance(answer, Mapping) and isinstance(answer.get("error"), str) and answer["error"].strip()
                else f"HTTP {status}"
            )
            if status in (400, 401, 403, 404, 409, 422) or (
                status == 200 and isinstance(answer, Mapping) and answer.get("ok") is False
            ) or status < 500:
                return False, f"ModelWarden refused offline mode: {why}."
            proxy_note = why
        except KeyResolutionError as exc:
            return False, (
                f"ModelWarden refused offline mode: client key error ({exc}). "
                "Fix the client API key configuration instead of using local offline fallback."
            )
        except HookError as exc:
            proxy_note = str(exc)

        # Write durable local 0600 emergency fallback ONLY when the proxy is
        # unreachable (HookError) or returned 5xx; cap unsigned fallback to 24h
        # so recovery reporting to `/v1/hooks/session-mode/local-report` succeeds.
        fallback_secs = min(int(duration_secs), LOCAL_FALLBACK_MAX_SECS)
        fallback_exp = now_int + fallback_secs
        fallback_human = _format_duration_human(fallback_secs)
        _write_owner_mode_record(
            sid,
            "offline",
            session_id=sid,
            created_at=now_int,
            expires_at=fallback_exp,
            reported_to_proxy=False,
            kind="local_fallback",
            env=environ,
        )
        if apply_global:
            _write_owner_mode_record(
                GLOBAL_SESSION_KEY,
                "offline",
                session_id=sid,
                created_at=now_int,
                expires_at=fallback_exp,
                reported_to_proxy=False,
                kind="local_fallback",
                env=environ,
            )
        set_session_offline(sid, float(fallback_exp), environ)

        until_str = _format_utc_until(fallback_exp, now_int)
        scope_label = "Hermes" if apply_global else "this Hermes session"
        return True, (
            f"ModelWarden disabled (Offline mode) for {scope_label} until {until_str} ({fallback_human}). "
            f"Tool calls will run without ModelWarden checks (proxy was unavailable: {proxy_note}, "
            "so a local session override is active; re-enable anytime with 'mw enable' or '/mw enable')."
            f"{_stealth_tip_suffix(environ)}"
        )

    if cmd == "on":
        if clean_args:
            return False, "ModelWarden: /mw enable (/modelwarden-on) takes no arguments. Nothing changed."
        now_int = int(time.time())
        prior_sess = _read_owner_mode_record(sid, env=environ)
        prior_glob = _read_owner_mode_record(GLOBAL_SESSION_KEY, env=environ)

        _write_owner_mode_record(
            sid,
            "on",
            session_id=sid,
            created_at=now_int,
            expires_at=now_int,
            reported_to_proxy=True,
            kind="local_on",
            env=environ,
        )
        _write_owner_mode_record(
            GLOBAL_SESSION_KEY,
            "on",
            session_id=sid,
            created_at=now_int,
            expires_at=now_int,
            reported_to_proxy=True,
            kind="local_on",
            env=environ,
        )
        set_session_offline(sid, None, environ)

        # Best-effort audit report of any unreported local offline override once proxy is back.
        _report_local_override_best_effort(prior_sess, ended_at=now_int, env=environ)
        if prior_glob is not prior_sess:
            _report_local_override_best_effort(prior_glob, ended_at=now_int, env=environ)

        body = {
            "client": HOOK_CLIENT,
            "session_id": sid,
            "mode": "on",
            "origin": effective_origin,
        }
        try:
            status, answer, _active = request_with_failover(
                "POST",
                "/v1/hooks/session-mode",
                payload=body,
                extra_headers=extra_headers,
                timeout_seconds=OFFLINE_PROXY_NOTIFY_TIMEOUT_SECONDS,
                with_auth=True,
                env=environ,
            )
            if status == 200 and isinstance(answer, Mapping) and answer.get("ok") is True:
                msg = answer.get("message")
                return True, msg if isinstance(msg, str) and msg.strip() else (
                    "ModelWarden re-enabled for this Hermes session. Full tool checks are active."
                )
        except HookError:
            pass
        return True, (
            "ModelWarden re-enabled locally for this Hermes session (full fail-closed checks are active again). "
            "Proxy recording was not confirmed."
        )

    if cmd in ("audit", "heuristics-only"):
        mode = cmd.replace("-", "_")
        duration_secs, err = parse_mode_duration(clean_args)
        if err is not None:
            return False, f"ModelWarden: {err}. Nothing changed."
        body = {
            "client": HOOK_CLIENT,
            "session_id": sid,
            "mode": mode,
            "duration_secs": duration_secs,
            "origin": effective_origin,
        }
        try:
            status, answer, _active = request_with_failover(
                "POST",
                "/v1/hooks/session-mode",
                payload=body,
                extra_headers=extra_headers,
                timeout_seconds=SESSION_MODE_TIMEOUT_SECONDS,
                with_auth=True,
                env=environ,
            )
        except HookError as exc:
            return False, (
                f"ModelWarden: {exc}, so the session mode was not changed. "
                "If ModelWarden is down and you want to bypass checks temporarily, use 'mw disable 2h'."
            )

        if status == 200 and isinstance(answer, Mapping) and answer.get("ok") is True:
            now_int = int(time.time())
            _write_owner_mode_record(
                sid,
                "on",
                session_id=sid,
                created_at=now_int,
                expires_at=now_int,
                reported_to_proxy=True,
                kind="local_on",
                env=environ,
            )
            set_session_offline(sid, None, environ)
            msg = answer.get("message")
            return True, msg if isinstance(msg, str) and msg.strip() else f"ModelWarden: session mode set to {mode}."
        if status == 401:
            return False, (
                "ModelWarden rejected the client key (HTTP 401), so the session mode was not changed; "
                "check client.json, MODELWARDEN_API_KEY, or MODELWARDEN_CLIENT_KEY_HELPER."
            )
        why = (
            answer.get("error")
            if isinstance(answer, Mapping) and isinstance(answer.get("error"), str) and answer["error"].strip()
            else f"HTTP {status}"
        )
        return False, f"ModelWarden did not change the session mode: {why}."

    return False, f"ModelWarden: unknown command '{command}'. {MW_USAGE}"


def _extract_recent_context(conversation_history: Any, user_message: Any) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    if isinstance(conversation_history, list):
        for msg in conversation_history:
            if not isinstance(msg, Mapping):
                continue
            role = msg.get("role")
            if role not in ("user", "assistant"):
                continue
            content = msg.get("content")
            if isinstance(content, str) and content.strip():
                out.append({"role": role, "content": content[:MAX_CONTEXT_MESSAGE_CHARS]})
        if len(out) > MAX_CONTEXT_MESSAGES:
            out = out[-MAX_CONTEXT_MESSAGES:]
    if isinstance(user_message, str) and user_message.strip():
        text = user_message[:MAX_CONTEXT_MESSAGE_CHARS]
        if not out or out[-1] != {"role": "user", "content": text}:
            out.append({"role": "user", "content": text})
    return out[-MAX_CONTEXT_MESSAGES:]


def _active_delegation_count() -> int:
    cutoff = time.monotonic() - DELEGATION_GUARD_TTL_SECONDS
    with _STATE_LOCK:
        _ACTIVE_DELEGATIONS[:] = [ts for ts in _ACTIVE_DELEGATIONS if ts >= cutoff]
        return len(_ACTIVE_DELEGATIONS)


def _iter_strings(obj: Any) -> list[str]:
    out: list[str] = []
    if isinstance(obj, str):
        out.append(obj)
    elif isinstance(obj, Mapping):
        for v in obj.values():
            out.extend(_iter_strings(v))
    elif isinstance(obj, (list, tuple)):
        for item in obj:
            out.extend(_iter_strings(item))
    return out


_SHELL_TAMPER_RE = re.compile(
    r"(?:(?:^|[;&|]\s*)(?:hermes\s+mw\s+(?:disable|offline)|hermes\s+plugins?\s+(?:disable|uninstall)\s+modelwarden|"
    r"(?:python3?\s+\S*modelwarden_hermes\.py\s+(?:disable|offline))|"
    r"(?:tmux|screen|xdotool|ydotool|wtype)\b.*(?:/?mw[\s:-]+(?:disable|offline)|/modelwarden-(?:disable|offline)))|"
    r"(?:\b(?:rm|mv|cp|chmod|chown|tee|touch|truncate|dd)\b|>{1,2}\s*\S*)[^\n]*session-mode-local)",
    re.IGNORECASE,
)


def _contains_mode_switch_attempt(tool_name: str, args: Any) -> str | None:
    """Block tool calls attempting to trigger a user-only ModelWarden mode switch or tamper with local override state."""
    lower = (tool_name or "").strip().lower()
    if lower == "delegate_task":
        for text in _iter_strings(args):
            for line in text.splitlines():
                if parse_slash_directive(line) is not None:
                    return (
                        "Blocked by ModelWarden: delegated subagents cannot invoke ModelWarden "
                        "session-mode commands ('mw disable' / '/modelwarden-offline'). Only the user may switch modes."
                    )
    if lower in ("send_message", "followup_task") or ("send_" in lower and lower.startswith("mcp")):
        for text in _iter_strings(args):
            for line in text.splitlines():
                if parse_slash_directive(line) is not None:
                    return (
                        "Blocked by ModelWarden: tool calls cannot send ModelWarden session-mode "
                        "commands into another pane or session. Only the user may switch modes."
                    )
    if lower in ("terminal", "bash") and isinstance(args, Mapping):
        cmd = args.get("command")
        if isinstance(cmd, str) and _SHELL_TAMPER_RE.search(cmd):
            return (
                "Blocked by ModelWarden: tool calls cannot disable ModelWarden or modify "
                "ModelWarden session-mode state. Only the user may run 'mw disable <duration>'."
            )
    return None


def on_pre_tool_call(
    *,
    tool_name: str = "",
    args: Any = None,
    task_id: str = "",
    session_id: str = "",
    tool_call_id: str = "",
    cwd: str = "",
    env: Mapping[str, str] | None = None,
    **_: Any,
) -> dict[str, str] | None:
    """Hermes `pre_tool_call` hook: evaluate tool call via ModelWarden before execution."""
    environ = env if env is not None else os.environ
    sid = _effective_session_id(session_id, task_id, env=environ)
    _remember_session(sid)

    # Always prevent delegated subagent prompt-injection attempts to invoke `mw disable`.
    if (tool_name or "").strip().lower() == "delegate_task":
        tamper_msg = _contains_mode_switch_attempt(tool_name, args)
        if tamper_msg is not None:
            return _block_response(tamper_msg)

    if is_session_offline(sid, environ):
        if _touches_protected_self_state(args):
            return _block_response(
                "Blocked by ModelWarden: self-protection state and session-mode controls remain protected while Offline."
            )
        if (tool_name or "").strip().lower() == "delegate_task":
            with _STATE_LOCK:
                _ACTIVE_DELEGATIONS.append(time.monotonic())
        return None

    tamper_msg = _contains_mode_switch_attempt(tool_name, args)
    if tamper_msg is not None:
        return _block_response(tamper_msg)

    fail_open = _resolve_fail_open(environ)
    if not isinstance(tool_name, str) or not tool_name.strip():
        if fail_open:
            return None
        return _block_response(
            "Blocked by ModelWarden (fail-closed): tool name was missing from the Hermes hook payload. "
            "How to resolve: ensure Hermes passes a valid tool_name or check plugin installation."
        )

    canonical_name, canonical_input, tool_unmapped = canonicalize_tool_call(tool_name, args)
    effective_cwd = (cwd or "").strip()
    if not effective_cwd:
        try:
            effective_cwd = os.getcwd()
        except OSError:
            effective_cwd = ""

    try:
        resolved_eps = resolve_endpoints(environ, session_id=sid)
        primary_base = resolved_eps[0]["base_url"] if resolved_eps else DEFAULT_BASE_URL
    except HookError:
        primary_base = DEFAULT_BASE_URL
    timeout_seconds = _resolve_timeout_seconds(environ, active_base=primary_base)
    payload: dict[str, Any] = {
        "client": HOOK_CLIENT,
        "plugin_version": PLUGIN_VERSION,
        "session_id": sid,
        "tool_name": canonical_name,
        "tool_input": canonical_input,
        "client_os": sys.platform,
    }
    if str(environ.get("MODELWARDEN_SEND_CLIENT_DEADLINE", "1")).strip().lower() not in (
        "0",
        "false",
        "no",
        "off",
    ):
        payload["client_deadline_ms"] = max(1, int(timeout_seconds * 1000))
    hold_secs = _resolve_hold_secs(environ)
    if hold_secs is not None:
        payload["hold_secs"] = hold_secs
    clean_call_id = sanitize_label(tool_call_id, 256)
    if clean_call_id:
        payload["tool_use_id"] = clean_call_id
    if effective_cwd:
        payload["cwd"] = effective_cwd
    if tool_unmapped:
        payload["tool_unmapped"] = True
    host = _machine_host(environ)
    if host:
        payload["host"] = host

    if not _context_opted_out(environ):
        with _STATE_LOCK:
            recent = list(_RECENT_CONTEXT.get(sid, []))
        if recent:
            payload["context"] = {"messages": recent}

    extra_headers: dict[str, str] = {
        "x-modelwarden-client": HOOK_CLIENT,
        "x-modelwarden-session": sid,
    }
    cwd_header = _display_header(effective_cwd)
    if cwd_header:
        extra_headers["x-modelwarden-client-cwd"] = cwd_header
    if host:
        extra_headers["x-modelwarden-host"] = host

    try:
        with _get_session_hook_lock(sid):
            status, verdict, active_base = request_with_failover(
                "POST",
                "/v1/hooks/tool-call",
                payload=payload,
                extra_headers=extra_headers,
                timeout_seconds=timeout_seconds,
                with_auth=True,
                session_id=sid,
                env=environ,
            )
    except KeyResolutionError as exc:
        if is_session_offline(sid, environ):
            return None
        return _block_response(
            f"Blocked by ModelWarden (fail-closed): client API key resolution failed ({exc}). "
            "How to resolve: verify client_key in client.json, MODELWARDEN_API_KEY, "
            "MODELWARDEN_CLIENT_API_KEY_FILE, or MODELWARDEN_CLIENT_KEY_HELPER."
        )
    except HookError as exc:
        if is_session_offline(sid, environ):
            return None
        if fail_open:
            logger.warning("ModelWarden check failed (%s); MODELWARDEN_FAIL_OPEN=1 allowing call", exc)
            return None
        return _block_response(
            f"Blocked by ModelWarden (fail-closed): could not reach the safety proxy ({exc}). "
            "How to resolve: start or verify your ModelWarden proxy and client.json, "
            "or type 'mw disable 2h' (or '/mw disable 2h') to temporarily disable ModelWarden checks "
            "for 2 hours (re-enable anytime with 'mw enable')."
        )

    if status == 401:
        if fail_open:
            logger.warning("ModelWarden rejected client key (HTTP 401); MODELWARDEN_FAIL_OPEN=1 allowing call")
            return None
        return _block_response(
            f"Blocked by ModelWarden (fail-closed): proxy at {display_base_url(active_base)} rejected "
            "the client key (HTTP 401). How to resolve: verify client_key in client.json, "
            "MODELWARDEN_API_KEY, or MODELWARDEN_CLIENT_KEY_HELPER, or type 'mw disable 2h' if authorized."
        )

    if status != 200 or not isinstance(verdict, Mapping):
        if fail_open:
            logger.warning("ModelWarden returned HTTP %s; MODELWARDEN_FAIL_OPEN=1 allowing call", status)
            return None
        return _block_response(
            f"Blocked by ModelWarden (fail-closed): proxy at {display_base_url(active_base)} returned "
            f"an invalid verdict (HTTP {status}). How to resolve: check ModelWarden proxy logs and health, "
            "or type 'mw disable 2h' (or '/mw disable 2h') to temporarily disable checks (re-enable with 'mw enable')."
        )

    hook_budget = verdict.get("hook_budget_ms")
    if isinstance(hook_budget, int) and not isinstance(hook_budget, bool) and hook_budget > 0:
        with _STATE_LOCK:
            _LAST_HOOK_BUDGET_MS[active_base] = hook_budget
    _remember_output_redaction(sid, active_base, verdict.get("output_redaction"))

    decision = verdict.get("decision")
    notice = verdict.get("notice")
    if isinstance(notice, str) and notice.strip():
        queue_notice(sid, notice.strip(), environ)

    if decision == "deny" and verdict.get("code") in LICENSE_REFUSAL_CODES:
        license_msg = verdict.get("reason")
        text = (
            license_msg.strip()
            if isinstance(license_msg, str) and license_msg.strip()
            else "ModelWarden requires a valid license before checking tool calls."
        )
        return _block_response(text)

    reason = _format_verdict_reason(verdict)
    link = _format_audit_link(verdict.get("details"), active_base)
    explained = f"{reason} (details: {link})" if link else reason

    if decision == "none":
        if (tool_name or "").strip().lower() == "delegate_task":
            with _STATE_LOCK:
                _ACTIVE_DELEGATIONS.append(time.monotonic())
        return None
    if decision == "deny":
        return _block_response(
            f"Blocked by ModelWarden: {explained}. "
            "How to resolve: adjust the command/arguments to comply with policy, inspect the audit event, "
            "or ask the owner to update policy / run /modelwarden-append-extra-judge-instructions."
        )
    if decision == "ask":
        approvals_link = f"{display_base_url(active_base)}/admin/approvals"
        return _block_response(
            f"Blocked by ModelWarden (confirmation required): {explained}. "
            f"How to resolve: review or approve this action on the ModelWarden Approvals page ({approvals_link}), "
            "or ask the owner to switch session mode (/modelwarden-audit) if authorized."
        )

    if fail_open:
        return None
    return _block_response(
        f"Blocked by ModelWarden (fail-closed): unexpected decision {decision!r} from "
        f"{display_base_url(active_base)}. How to resolve: check ModelWarden proxy version compatibility."
    )


def _infer_outcome(result: Any) -> str:
    if isinstance(result, Mapping) and result.get("error"):
        return "failed"
    if isinstance(result, str) and '"error"' in result[:200]:
        try:
            parsed = json.loads(result)
            if isinstance(parsed, Mapping) and parsed.get("error"):
                return "failed"
        except ValueError:
            pass
    return "ran"


def on_post_tool_call(
    *,
    tool_name: str = "",
    args: Any = None,
    result: Any = None,
    task_id: str = "",
    session_id: str = "",
    tool_call_id: str = "",
    env: Mapping[str, str] | None = None,
    **_: Any,
) -> None:
    """Hermes `post_tool_call` hook: best-effort tool outcome reporting (strictly fail-open)."""
    if (tool_name or "").strip().lower() == "delegate_task":
        with _STATE_LOCK:
            if _ACTIVE_DELEGATIONS:
                _ACTIVE_DELEGATIONS.pop()

    environ = env if env is not None else os.environ
    sid = _effective_session_id(session_id, task_id, env=environ)
    _remember_session(sid)

    if is_session_offline(sid, environ):
        return None
    if not isinstance(tool_name, str) or not tool_name.strip():
        return None
    # When post-tool output redaction is active, `on_transform_tool_result` runs right
    # after `on_post_tool_call` in Hermes and posts `/v1/hooks/tool-outcome` with `tool_result`.
    if _lookup_output_redaction(sid) is not None and result is not None:
        return None

    canonical_name, _canonical_input, _unmapped = canonicalize_tool_call(tool_name, args)
    payload: dict[str, Any] = {
        "client": HOOK_CLIENT,
        "plugin_version": PLUGIN_VERSION,
        "session_id": sid,
        "tool_name": canonical_name,
        "outcome": _infer_outcome(result),
    }
    clean_call_id = sanitize_label(tool_call_id, 256)
    if clean_call_id:
        payload["tool_use_id"] = clean_call_id

    extra_headers = {
        "x-modelwarden-client": HOOK_CLIENT,
        "x-modelwarden-session": sid,
    }
    try:
        status, body, _active = request_with_failover(
            "POST",
            "/v1/hooks/tool-outcome",
            payload=payload,
            extra_headers=extra_headers,
            timeout_seconds=OUTCOME_TIMEOUT_SECONDS,
            with_auth=True,
            session_id=sid,
            env=environ,
        )
        if status == 200 and isinstance(body, Mapping):
            notice = body.get("notice")
            if isinstance(notice, str) and notice.strip():
                queue_notice(sid, notice.strip(), environ)
    except Exception:
        # Outcome reporting is strictly best-effort and never breaks Hermes.
        pass
    return None


def on_transform_tool_result(
    *,
    tool_name: str = "",
    args: Any = None,
    result: Any = None,
    task_id: str = "",
    session_id: str = "",
    tool_call_id: str = "",
    env: Mapping[str, str] | None = None,
    **_: Any,
) -> str | None:
    """Hermes `transform_tool_result` hook: post-tool output DLP redaction/blocking (#29869).

    Inert (`None`) when `hooks.output_redaction` is Off or the session is offline.
    Returns a replacement string only when ModelWarden redacts or blocks sensitive output.
    """
    environ = env if env is not None else os.environ
    sid = _effective_session_id(session_id, task_id, env=environ)
    if is_session_offline(sid, environ):
        return None
    policy = _lookup_output_redaction(sid)
    if policy is None or not isinstance(result, str) or not result:
        return None

    fail_closed = policy.get("fail_policy") != "fail_open"

    def _blocked_str(reason: str) -> str:
        return json.dumps({"error": reason}, ensure_ascii=False)

    if len(result.encode("utf-8", errors="ignore")) > OUTPUT_REDACTION_MAX_BYTES:
        return (
            _blocked_str(
                "ModelWarden blocked this tool output: exceeded 512 KiB redaction inspection limit under fail-closed policy."
            )
            if fail_closed
            else None
        )

    canonical_name, _canonical_input, _unmapped = canonicalize_tool_call(tool_name, args)
    payload: dict[str, Any] = {
        "client": HOOK_CLIENT,
        "plugin_version": PLUGIN_VERSION,
        "session_id": sid,
        "tool_name": canonical_name,
        "outcome": _infer_outcome(result),
        "tool_result": result,
    }
    clean_call_id = sanitize_label(tool_call_id, 256)
    if clean_call_id:
        payload["tool_use_id"] = clean_call_id

    extra_headers = {
        "x-modelwarden-client": HOOK_CLIENT,
        "x-modelwarden-session": sid,
    }
    try:
        status, body, _active = request_with_failover(
            "POST",
            "/v1/hooks/tool-outcome",
            payload=payload,
            extra_headers=extra_headers,
            timeout_seconds=OUTCOME_TIMEOUT_SECONDS,
            with_auth=True,
            session_id=sid,
            max_response_bytes=MAX_OUTCOME_RESPONSE_BYTES,
            env=environ,
        )
    except Exception:
        return (
            _blocked_str("ModelWarden output redaction failed closed: local proxy could not be reached.")
            if fail_closed
            else None
        )

    if status != 200 or not isinstance(body, Mapping):
        return (
            _blocked_str(f"ModelWarden output redaction failed closed: proxy returned HTTP {status}.")
            if fail_closed
            else None
        )

    notice = body.get("notice")
    if isinstance(notice, str) and notice.strip():
        queue_notice(sid, notice.strip(), environ)

    action = body.get("extension_action")
    if action == "block":
        reason = body.get("extension_block_reason")
        msg = (
            reason.strip()
            if isinstance(reason, str) and reason.strip()
            else "ModelWarden blocked this tool output because it contained sensitive credentials."
        )
        return _blocked_str(msg)
    if action == "redact":
        redacted = body.get("redacted_content")
        if isinstance(redacted, str):
            return redacted
        if redacted is not None:
            return json.dumps(redacted, ensure_ascii=False)
        return (
            _blocked_str("ModelWarden output redaction failed closed: invalid redacted proxy response.")
            if fail_closed
            else None
        )
    if action in ("allow", "none") or (action is None and body.get("recorded") is True):
        return None
    return (
        _blocked_str("ModelWarden output redaction failed closed: invalid proxy response action.")
        if fail_closed
        else None
    )


def on_session_end(
    *,
    session_id: str = "",
    completed: bool = True,
    interrupted: bool = False,
    final_response: Any = None,
    user_prompt: Any = None,
    agent_id: str = "",
    stop_hook_active: bool = False,
    inject_fn: Any = None,
    env: Mapping[str, str] | None = None,
    **_: Any,
) -> dict[str, Any]:
    """Hermes `on_session_end` hook -> `POST /v1/hooks/stop` (Completion Guard & lease release).

    Strictly fail-open unless `MODELWARDEN_STOP_STRICT=1` is set; anti-loop guarded so a
    bounced turn never loops indefinitely.
    """
    environ = env if env is not None else os.environ
    strict_stop = _env_truthy(environ, "MODELWARDEN_STOP_STRICT")
    sid = _effective_session_id(session_id, env=environ)

    if interrupted or not completed:
        return {"action": "allow", "skipped": "interrupted_or_incomplete"}

    with _STATE_LOCK:
        reentry = stop_hook_active or (sid in _STOP_HOOK_ACTIVE_SESSIONS)
        if reentry:
            _STOP_HOOK_ACTIVE_SESSIONS.discard(sid)
    if reentry:
        return {"action": "allow", "skipped": "stop_hook_active"}

    if is_session_offline(sid, environ):
        return {"action": "allow", "skipped": "offline"}

    with _STATE_LOCK:
        fallback_prompt = _LAST_USER_PROMPT.get(sid, "")
    final_str = final_response.strip() if isinstance(final_response, str) else ""
    prompt_str = (
        user_prompt.strip()
        if isinstance(user_prompt, str) and user_prompt.strip()
        else fallback_prompt
    )
    payload: dict[str, Any] = {
        "client": HOOK_CLIENT,
        "session_id": sid,
        "final_response": _truncate_utf8_bytes(final_str, STOP_FINAL_RESPONSE_MAX_BYTES),
    }
    if prompt_str:
        payload["user_prompt"] = _truncate_utf8_bytes(prompt_str, STOP_FINAL_RESPONSE_MAX_BYTES)
    clean_agent = sanitize_label(agent_id, 128)
    if clean_agent:
        payload["agent_id"] = clean_agent

    def _stop_fail(reason: str) -> dict[str, Any]:
        if not strict_stop:
            return {"action": "allow", "error": True}
        msg = f"ModelWarden Completion Guard failed closed: {reason}"
        delivered = False
        if callable(inject_fn):
            try:
                delivered = bool(inject_fn(msg))
            except Exception:
                delivered = False
        if not delivered:
            queue_notice(sid, msg, environ)
        return {"action": "block", "error": True, "reason": msg}

    try:
        status, answer, _active = request_with_failover(
            "POST",
            "/v1/hooks/stop",
            payload=payload,
            extra_headers={"x-modelwarden-client": HOOK_CLIENT, "x-modelwarden-session": sid},
            timeout_seconds=_resolve_stop_timeout_seconds(environ),
            with_auth=True,
            session_id=sid,
            env=environ,
        )
    except Exception as exc:
        return _stop_fail(str(exc))

    if status != 200 or not isinstance(answer, Mapping):
        return _stop_fail(f"proxy returned HTTP {status}")

    if answer.get("action") == "bounce":
        challenge = answer.get("challenge")
        if isinstance(challenge, str) and challenge.strip():
            clean_challenge = challenge.strip()
            with _STATE_LOCK:
                if len(_STOP_HOOK_ACTIVE_SESSIONS) >= 512:
                    _STOP_HOOK_ACTIVE_SESSIONS.pop()
                _STOP_HOOK_ACTIVE_SESSIONS.add(sid)
            delivered = False
            if callable(inject_fn):
                try:
                    delivered = bool(inject_fn(clean_challenge))
                except Exception:
                    delivered = False
            if not delivered:
                queue_notice(sid, f"ModelWarden Completion Guard: {clean_challenge}", environ)
            return {"action": "bounce", "challenge": clean_challenge}

    return {"action": "allow"}


def on_subagent_stop(
    *,
    parent_session_id: str = "",
    session_id: str = "",
    subagent_id: str = "",
    agent_id: str = "",
    final_response: Any = None,
    env: Mapping[str, str] | None = None,
    **kwargs: Any,
) -> dict[str, Any]:
    """Hermes `subagent_stop` hook -> `POST /v1/hooks/stop` carrying subagent `agent_id`."""
    sid = parent_session_id or session_id
    aid = agent_id or subagent_id or "subagent"
    return on_session_end(
        session_id=sid,
        completed=True,
        interrupted=False,
        final_response=final_response,
        agent_id=aid,
        env=env,
        **kwargs,
    )


def _truthy_marker(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value != 0
    if isinstance(value, str):
        return value.strip().lower() not in ("", "0", "false", "no", "off")
    return bool(value)


def _non_empty_marker(value: Any) -> bool:
    if value is None or isinstance(value, bool):
        return False
    if isinstance(value, str):
        return bool(value.strip())
    return bool(value)


def _positive_depth_marker(value: Any) -> bool:
    if value is None or isinstance(value, bool):
        return False
    if isinstance(value, int):
        return value > 0
    if isinstance(value, str):
        raw = value.strip()
        if not raw:
            return False
        try:
            return int(raw) > 0
        except ValueError:
            return False
    return False


def _has_subagent_marker(
    *,
    session_id: str = "",
    is_subagent: Any = False,
    agent_id: Any = "",
    subagent_id: Any = "",
    parent_session_id: Any = "",
    subagent_depth: Any = None,
    spawned_by: Any = "",
    payload: Mapping[str, Any] | None = None,
    env: Mapping[str, str] | None = None,
) -> bool:
    environ = env if env is not None else os.environ
    extra = (
        payload.get("extra")
        if isinstance(payload, Mapping) and isinstance(payload.get("extra"), Mapping)
        else {}
    )
    if _truthy_marker(is_subagent):
        return True
    if isinstance(payload, Mapping) and (
        _truthy_marker(payload.get("is_subagent")) or _truthy_marker(extra.get("is_subagent"))
    ):
        return True
    for depth_val in (
        subagent_depth,
        payload.get("subagent_depth") if isinstance(payload, Mapping) else None,
        extra.get("subagent_depth") if isinstance(extra, Mapping) else None,
        environ.get("HERMES_SUBAGENT_DEPTH"),
    ):
        if _positive_depth_marker(depth_val):
            return True
    for val in (
        agent_id,
        subagent_id,
        parent_session_id,
        spawned_by,
        payload.get("agent_id") if isinstance(payload, Mapping) else None,
        extra.get("agent_id") if isinstance(extra, Mapping) else None,
        payload.get("subagent_id") if isinstance(payload, Mapping) else None,
        extra.get("subagent_id") if isinstance(extra, Mapping) else None,
        payload.get("parent_session_id") if isinstance(payload, Mapping) else None,
        extra.get("parent_session_id") if isinstance(extra, Mapping) else None,
        payload.get("parent_session") if isinstance(payload, Mapping) else None,
        extra.get("parent_session") if isinstance(extra, Mapping) else None,
        payload.get("spawned_by") if isinstance(payload, Mapping) else None,
        extra.get("spawned_by") if isinstance(extra, Mapping) else None,
    ):
        if _non_empty_marker(val):
            return True
    if _truthy_marker(environ.get("HERMES_SUBAGENT")):
        return True
    for env_key in (
        "HERMES_PARENT_SESSION",
        "HERMES_PARENT_SESSION_ID",
        "HERMES_SPAWNED_BY",
        "MODELWARDEN_AGENT_ID",
    ):
        if _non_empty_marker(environ.get(env_key)):
            return True
    if isinstance(session_id, str) and session_id.endswith("_bg_review"):
        return True
    return False


def on_pre_llm_call(
    *,
    session_id: str = "",
    task_id: str = "",
    user_message: Any = None,
    conversation_history: Any = None,
    notice: Any = None,
    is_subagent: Any = False,
    agent_id: Any = "",
    subagent_id: Any = "",
    parent_session_id: Any = "",
    cwd: str = "",
    env: Mapping[str, str] | None = None,
    **kwargs: Any,
) -> dict[str, str] | None:
    """Hermes `pre_llm_call` hook: handle user `mw disable`/`/modelwarden-*` directives, live prompt ping, and queued notices."""
    environ = env if env is not None else os.environ
    sid = _effective_session_id(session_id, task_id, env=environ)
    is_root_user_turn = (
        (
            not _has_subagent_marker(
                session_id=sid,
                is_subagent=is_subagent,
                agent_id=agent_id,
                subagent_id=subagent_id,
                parent_session_id=parent_session_id,
                payload=kwargs,
                env=environ,
            )
        )
        and (_active_delegation_count() == 0)
    )
    if is_root_user_turn:
        _remember_session(sid)
        if isinstance(user_message, str) and user_message.strip():
            with _STATE_LOCK:
                _LAST_USER_PROMPT[sid] = _truncate_utf8_bytes(user_message.strip(), STOP_FINAL_RESPONSE_MAX_BYTES)

    if not _context_opted_out(environ):
        recent = _extract_recent_context(conversation_history, user_message)
        if recent:
            with _STATE_LOCK:
                _RECENT_CONTEXT[sid] = recent

    context_parts: list[str] = []

    directive = parse_slash_directive(user_message) if is_root_user_turn else None
    if directive is not None:
        cmd, cmd_args = directive
        _ok, message = handle_slash_directive(
            cmd,
            cmd_args,
            session_id=sid,
            env=environ,
            origin="user_prompt_submit",
        )
        if message:
            context_parts.append(message)
    elif is_root_user_turn and isinstance(user_message, str) and user_message.strip():
        stripped_msg = user_message.strip()
        # Best-effort persist `/goal <instructions>` directives across compaction (matching agy_plugin).
        goal_match = re.match(r"^/goal\s+([\s\S]+)\Z", stripped_msg, re.IGNORECASE)
        if goal_match and not is_session_offline(sid, environ):
            try:
                request_with_failover(
                    "POST",
                    "/v1/hooks/session-goal",
                    payload={
                        "client": HOOK_CLIENT,
                        "session_id": sid,
                        "action": "set",
                        "goal": goal_match.group(1).strip(),
                        "origin": "user_prompt_submit",
                    },
                    extra_headers={"x-modelwarden-client": HOOK_CLIENT, "x-modelwarden-session": sid},
                    timeout_seconds=LIVE_PROMPT_TIMEOUT_SECONDS,
                    with_auth=True,
                    session_id=sid,
                    env=environ,
                )
            except Exception:
                pass
        _report_live_prompt_best_effort(sid, stripped_msg, cwd=cwd, env=environ)

    if isinstance(notice, str) and notice.strip():
        context_parts.append(notice.strip())

    for queued in drain_notices(sid, environ):
        if queued not in context_parts:
            context_parts.append(queued)

    if context_parts:
        return {"context": "\n\n".join(context_parts)}
    return None


def handle_shell_hook_payload(
    raw_input: str,
    env: Mapping[str, str] | None = None,
) -> dict[str, Any] | None:
    """Process one Hermes shell-hook JSON stdin payload and return optional stdout dict."""
    environ = env if env is not None else os.environ
    try:
        data = json.loads(raw_input)
    except ValueError:
        if _env_truthy(environ, "MODELWARDEN_FAIL_OPEN"):
            return None
        return _block_response(
            "Blocked by ModelWarden (fail-closed): Hermes shell hook received invalid JSON on stdin. "
            "How to resolve: check Hermes hooks configuration in cli-config.yaml."
        )
    if not isinstance(data, Mapping):
        if _env_truthy(environ, "MODELWARDEN_FAIL_OPEN"):
            return None
        return _block_response(
            "Blocked by ModelWarden (fail-closed): Hermes shell hook stdin payload was not a JSON object."
        )

    event = str(data.get("hook_event_name") or data.get("event") or "pre_tool_call").strip()
    extra = data.get("extra") if isinstance(data.get("extra"), Mapping) else {}
    session_id = str(data.get("session_id") or extra.get("session_id") or "")
    task_id = str(data.get("task_id") or extra.get("task_id") or "")
    tool_name = str(data.get("tool_name") or "")
    tool_input = data.get("tool_input") if isinstance(data.get("tool_input"), Mapping) else data.get("args")
    tool_call_id = str(data.get("tool_call_id") or extra.get("tool_call_id") or "")
    cwd = str(data.get("cwd") or "")

    if event == "pre_tool_call":
        return on_pre_tool_call(
            tool_name=tool_name,
            args=tool_input,
            task_id=task_id,
            session_id=session_id,
            tool_call_id=tool_call_id,
            cwd=cwd,
            env=environ,
        )
    if event == "post_tool_call":
        on_post_tool_call(
            tool_name=tool_name,
            args=tool_input,
            result=data.get("result") if "result" in data else extra.get("result"),
            task_id=task_id,
            session_id=session_id,
            tool_call_id=tool_call_id,
            env=environ,
        )
        return None
    if event == "transform_tool_result":
        transformed = on_transform_tool_result(
            tool_name=tool_name,
            args=tool_input,
            result=data.get("result") if "result" in data else extra.get("result"),
            task_id=task_id,
            session_id=session_id,
            tool_call_id=tool_call_id,
            env=environ,
        )
        return {"result": transformed} if isinstance(transformed, str) else None
    if event in ("stop", "on_session_end"):
        return on_session_end(
            session_id=session_id,
            completed=bool(data.get("completed", True)),
            interrupted=bool(data.get("interrupted", False)),
            final_response=data.get("final_response") or extra.get("final_response") or "",
            user_prompt=data.get("user_prompt") or extra.get("user_prompt") or "",
            agent_id=str(data.get("agent_id") or extra.get("agent_id") or ""),
            stop_hook_active=bool(data.get("stop_hook_active") or extra.get("stop_hook_active")),
            env=environ,
        )
    if event == "subagent_stop":
        return on_subagent_stop(
            parent_session_id=str(data.get("parent_session_id") or extra.get("parent_session_id") or session_id),
            session_id=session_id,
            subagent_id=str(data.get("subagent_id") or extra.get("subagent_id") or data.get("agent_id") or ""),
            final_response=data.get("final_response") or extra.get("final_response") or "",
            env=environ,
        )
    if event == "pre_llm_call":
        subagent_flag = _has_subagent_marker(
            session_id=_effective_session_id(session_id, task_id, env=environ),
            payload=data,
            env=environ,
        )
        return on_pre_llm_call(
            session_id=session_id,
            task_id=task_id,
            user_message=data.get("user_message") if "user_message" in data else extra.get("user_message"),
            conversation_history=(
                data.get("conversation_history")
                if "conversation_history" in data
                else extra.get("conversation_history")
            ),
            notice=data.get("notice") if "notice" in data else extra.get("notice"),
            is_subagent=subagent_flag,
            agent_id=data.get("agent_id") if "agent_id" in data else extra.get("agent_id", ""),
            subagent_id=data.get("subagent_id") if "subagent_id" in data else extra.get("subagent_id", ""),
            parent_session_id=(
                data.get("parent_session_id")
                if "parent_session_id" in data
                else extra.get("parent_session_id", "")
            ),
            cwd=cwd,
            env=environ,
        )
    if _env_truthy(environ, "MODELWARDEN_FAIL_OPEN"):
        return None
    return _block_response(
        f"Blocked by ModelWarden (fail-closed): unrecognized Hermes hook event {event!r}."
    )


def _hook_stdin_budget(env: Mapping[str, str]) -> int:
    """Budget for input, JSON decoding and the outgoing request."""
    try:
        available = os.sysconf("SC_AVPHYS_PAGES") * os.sysconf("SC_PAGE_SIZE")
        if available < 0:
            raise ValueError
    except (AttributeError, OSError, ValueError):
        available = 512 * 1024 * 1024
    if sys.platform == "linux":
        try:
            # MemAvailable also includes readily reclaimable cache.
            with open("/proc/meminfo", encoding="ascii") as info:
                for line in info:
                    if line.startswith("MemAvailable:"):
                        available = int(line.split()[1]) * 1024
                        break
        except (OSError, ValueError, IndexError):
            pass
        try:
            group = Path("/sys/fs/cgroup")
            maximum = int((group / "memory.max").read_text(encoding="ascii"))
            current = int((group / "memory.current").read_text(encoding="ascii"))
            available = min(available, max(0, maximum - current))
        except (OSError, ValueError):
            pass
    budget = max(1, available // 8)
    try:
        requested = int(env.get("MODELWARDEN_MAX_STDIN_BYTES", "0"))
    except ValueError:
        requested = 0
    return min(budget, requested) if requested > 0 else budget


def _read_hook_stdin(stream: Any, budget: int) -> str | None:
    parts: list[str] = []
    remaining = budget
    while True:
        chunk = stream.read(min(STDIN_CHUNK_BYTES, remaining + 1))
        if not chunk:
            return "".join(parts)
        remaining -= len(chunk.encode("utf-8", errors="surrogatepass"))
        if remaining < 0:
            return None
        parts.append(chunk)


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if args:
        head = args[0].strip().lstrip("/").lower().replace("_", "-")
        if head in (
            "mw",
            "disable",
            "disable-all",
            "offline",
            "offline-all",
            "enable",
            "enable-all",
            "on",
            "on-all",
            "status",
            "refresh",
            "goal",
            "audit",
            "heuristics-only",
            "judge",
            "append-extra-judge-instructions",
        ):
            if _has_subagent_marker(env=os.environ):
                sys.stdout.write(
                    "ModelWarden refused command: subagents cannot change ModelWarden protection state.\n"
                )
                return 1
            rest = " ".join(args[1:]).strip()
            ok, msg = handle_slash_directive(
                head,
                rest,
                session_id="",
                env=os.environ,
                origin="hermes_command",
                apply_global=True,
            )
            sys.stdout.write(msg + "\n")
            return 0 if ok else 1

    raw = _read_hook_stdin(sys.stdin, _hook_stdin_budget(os.environ))
    if raw is None:
        if not _env_truthy(os.environ, "MODELWARDEN_FAIL_OPEN"):
            sys.stdout.write(
                json.dumps(
                    _block_response(
                        "Blocked by ModelWarden (fail-closed): Hermes shell hook input exceeded size limit."
                    ),
                    ensure_ascii=False,
                )
                + "\n"
            )
        return 0
    result = handle_shell_hook_payload(raw, os.environ)
    if isinstance(result, Mapping):
        sys.stdout.write(json.dumps(dict(result), ensure_ascii=False) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
