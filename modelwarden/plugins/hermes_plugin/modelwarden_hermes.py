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

import hashlib
import http.client
import json
import logging
import os
import re
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any, Mapping
from urllib.parse import urlsplit

logger = logging.getLogger(__name__)

PLUGIN_VERSION = "1.0.0"
HOOK_CLIENT = "hermes"
DEFAULT_BASE_URL = "http://127.0.0.1:3758"
DEFAULT_TIMEOUT_SECONDS = 120.0
DEFAULT_CONNECT_TIMEOUT_SECONDS = 2.0
OUTCOME_TIMEOUT_SECONDS = 2.0
SESSION_MODE_TIMEOUT_SECONDS = 5.0
HEALTH_TIMEOUT_SECONDS = 3.0
KEY_HELPER_TIMEOUT_SECONDS = 10.0
KEY_HELPER_TTL_SECONDS = 300.0
KEY_HELPER_MAX_OUTPUT_BYTES = 16 * 1024

MAX_STATE_BYTES = 64 * 1024
MAX_KEY_BYTES = 16 * 1024
MAX_RESPONSE_BYTES = 64 * 1024
MAX_STDIN_BYTES = 8 * 1024 * 1024
MAX_REASON_CHARS = 600
MAX_PENDING_NOTICES_PER_SESSION = 16
MAX_CONTEXT_MESSAGES = 16
MAX_CONTEXT_MESSAGE_CHARS = 4000

MODE_DEFAULT_SECS = 7200
MODE_MIN_SECS = 60
MODE_MAX_SECS = 31_536_000_000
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

SLASH_COMMAND_DESCRIPTIONS: dict[str, tuple[str, str]] = {
    "modelwarden-offline": (
        "Skip ModelWarden tool checks for this session (default 2h; e.g. 30m, 8h, 7d, forever)",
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
    "modelwarden-on": (
        "End any active ModelWarden session mode and restore full checks immediately",
        "",
    ),
    "modelwarden-append-extra-judge-instructions": (
        "Set, append (+/add), show, or clear per-session ModelWarden judge instructions",
        "[instructions | + more | show | clear]",
    ),
    "modelwarden-status": (
        "Show ModelWarden Hermes plugin version, proxy reachability, key source, and fail policy",
        "",
    ),
}

_SLASH_DIRECTIVE_RE = re.compile(
    r"^\s*/?(?:modelwarden[-_](offline|audit|heuristics[-_]only|on|status|"
    r"append[-_]extra[-_]judge[-_]instructions))(?:\s+([\s\S]*))?\Z",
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


class HookError(Exception):
    """Structured error whose message is safe to show the user (never carries secrets)."""


class KeyResolutionError(HookError):
    """Failure to resolve or read a client API key."""


class DestinationError(HookError):
    """Refused proxy destination URL."""


def _reset_state_for_tests() -> None:
    """Clear in-memory caches and queues (test helper)."""
    global _LAST_SESSION_ID
    with _STATE_LOCK:
        _PENDING_NOTICES.clear()
        _OFFLINE_SESSIONS.clear()
        _RECENT_CONTEXT.clear()
        _HELPER_CACHE.clear()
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
            return Path(explicit).expanduser()
    home_raw = (environ.get("HOME") or environ.get("USERPROFILE") or "").strip()
    if sys.platform == "win32":
        appdata = (environ.get("APPDATA") or "").strip()
        return Path(appdata) / "modelwarden" / "client.json" if appdata else None
    if sys.platform == "darwin":
        return Path(home_raw) / "Library" / "Application Support" / "modelwarden" / "client.json" if home_raw else None
    xdg = (environ.get("XDG_CONFIG_HOME") or "").strip()
    if xdg and os.path.isabs(xdg):
        return Path(xdg) / "modelwarden" / "client.json"
    if home_raw:
        return Path(home_raw) / ".config" / "modelwarden" / "client.json"
    return Path.home() / ".config" / "modelwarden" / "client.json"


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
        "path": str(path),
    }


def resolve_endpoints(env: Mapping[str, str] | None = None) -> list[dict[str, Any]]:
    """Resolve ordered proxy endpoints: explicit env > client.json > default localhost."""
    environ = env if env is not None else os.environ
    discovery = read_discovery(environ)
    disc_by_url = {ep["base_url"]: ep for ep in discovery.get("endpoints", [])}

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
                    "priority": idx + 1,
                    "ca_cert": matched["ca_cert"] if matched else None,
                    "key_spec": matched["key_spec"] if matched else None,
                    "source": "MODELWARDEN_URLS",
                }
            )
        if out:
            return out

    explicit_base = (environ.get("MODELWARDEN_BASE_URL") or "").strip()
    if explicit_base:
        norm = validate_destination(explicit_base)
        matched = disc_by_url.get(norm)
        return [
            {
                "base_url": norm,
                "priority": 1,
                "ca_cert": matched["ca_cert"] if matched else None,
                # Only reuse client.json's key when pointing at the same discovered origin.
                "key_spec": matched["key_spec"] if matched else None,
                "source": "MODELWARDEN_BASE_URL",
            }
        ]

    if discovery.get("endpoints"):
        return list(discovery["endpoints"])

    return [
        {
            "base_url": DEFAULT_BASE_URL,
            "priority": 1,
            "ca_cert": None,
            "key_spec": None,
            "source": "default",
        }
    ]


def _run_key_helper(command: str, env: Mapping[str, str], *, force_refresh: bool = False) -> str:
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

    shell_cmd = ["cmd", "/c", command] if sys.platform == "win32" else ["sh", "-c", command]
    try:
        proc = subprocess.run(
            shell_cmd,
            capture_output=True,
            timeout=KEY_HELPER_TIMEOUT_SECONDS,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise KeyResolutionError("MODELWARDEN_CLIENT_KEY_HELPER timed out") from exc
    except OSError as exc:
        raise KeyResolutionError("MODELWARDEN_CLIENT_KEY_HELPER could not be started") from exc

    if proc.returncode != 0:
        raise KeyResolutionError(f"MODELWARDEN_CLIENT_KEY_HELPER exited with status {proc.returncode}")
    raw = (proc.stdout or b"")[:KEY_HELPER_MAX_OUTPUT_BYTES].decode("utf-8", errors="replace")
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
) -> tuple[str | None, str]:
    """Resolve `(bearer_key_or_none, source_label)` without ever logging the secret."""
    environ = env if env is not None else os.environ
    for var in ("MODELWARDEN_CLIENT_API_KEY", "MODELWARDEN_API_KEY"):
        val = (environ.get(var) or "").strip()
        if val:
            return val, var

    helper = (environ.get("MODELWARDEN_CLIENT_KEY_HELPER") or "").strip()
    if helper:
        return _run_key_helper(helper, environ, force_refresh=force_refresh_helper), "MODELWARDEN_CLIENT_KEY_HELPER"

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


def set_session_offline(
    session_id: str,
    expires_at: float | None,
    env: Mapping[str, str] | None = None,
) -> None:
    """Record or clear a proxy-confirmed Offline grant for a Hermes session."""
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


def is_session_offline(session_id: str, env: Mapping[str, str] | None = None) -> bool:
    """Return True if a proxy-confirmed, unexpired Offline grant is active for `session_id`."""
    sid = _valid_session_id(session_id)
    if not sid:
        return False
    now = time.time()
    with _STATE_LOCK:
        exp = _OFFLINE_SESSIONS.get(sid)
        if exp is not None:
            if exp > now:
                return True
            _OFFLINE_SESSIONS.pop(sid, None)
        state = _load_persisted_state(env)
        persisted_exp = state["offline"].get(sid)
        if isinstance(persisted_exp, (int, float)) and persisted_exp > now:
            _OFFLINE_SESSIONS[sid] = float(persisted_exp)
            return True
    return False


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


def _http_request_once(
    base_url: str,
    method: str,
    path: str,
    *,
    body_bytes: bytes | None,
    headers: Mapping[str, str],
    timeout_seconds: float,
    ca_cert: str | None = None,
) -> tuple[int, bytes]:
    parts = urlsplit(base_url)
    scheme = parts.scheme.lower()
    host = parts.hostname
    if not host:
        raise DestinationError("proxy endpoint has no hostname")
    port = parts.port or (443 if scheme == "https" else 80)
    prefix = parts.path.rstrip("/")
    full_path = f"{prefix}{path}" if prefix else path

    conn: http.client.HTTPConnection
    if scheme == "https":
        ctx = ssl.create_default_context(cafile=ca_cert if ca_cert else None)
        conn = http.client.HTTPSConnection(host, port, timeout=timeout_seconds, context=ctx)
    else:
        conn = http.client.HTTPConnection(host, port, timeout=timeout_seconds)

    try:
        conn.request(method, full_path, body=body_bytes, headers=dict(headers))
        resp = conn.getresponse()
        raw = resp.read(MAX_RESPONSE_BYTES + 1)
        if len(raw) > MAX_RESPONSE_BYTES:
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
    with_auth: bool = True,
    env: Mapping[str, str] | None = None,
) -> tuple[int, dict[str, Any] | None, str]:
    """Send an HTTP request across resolved ModelWarden endpoints with failover."""
    environ = env if env is not None else os.environ
    endpoints = resolve_endpoints(environ)
    body_bytes = (
        json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        if payload is not None
        else None
    )

    last_error: Exception | None = None
    last_status: int | None = None
    last_body: dict[str, Any] | None = None
    last_base: str = endpoints[0]["base_url"]

    for ep in endpoints:
        base_url = ep["base_url"]
        last_base = base_url
        headers: dict[str, str] = {
            "Accept": "application/json",
            "x-modelwarden-client": HOOK_CLIENT,
            "x-modelwarden-client-version": PLUGIN_VERSION,
        }
        if body_bytes is not None:
            headers["Content-Type"] = "application/json"
        if extra_headers:
            for k, v in extra_headers.items():
                if isinstance(k, str) and isinstance(v, str) and v:
                    headers[k] = v

        key_source = "none"
        if with_auth:
            key, key_source = resolve_client_key(ep, environ)
            if key:
                headers["Authorization"] = f"Bearer {key}"

        try:
            status, raw = _http_request_once(
                base_url,
                method,
                path,
                body_bytes=body_bytes,
                headers=headers,
                timeout_seconds=timeout_seconds,
                ca_cert=ep.get("ca_cert"),
            )
            # Single retry on 401 when using a dynamic key helper.
            if status == 401 and with_auth and key_source == "MODELWARDEN_CLIENT_KEY_HELPER":
                refreshed_key, _ = resolve_client_key(ep, environ, force_refresh_helper=True)
                if refreshed_key:
                    headers["Authorization"] = f"Bearer {refreshed_key}"
                    status, raw = _http_request_once(
                        base_url,
                        method,
                        path,
                        body_bytes=body_bytes,
                        headers=headers,
                        timeout_seconds=timeout_seconds,
                        ca_cert=ep.get("ca_cert"),
                    )
        except (OSError, http.client.HTTPException, TimeoutError) as exc:
            last_error = exc
            continue

        parsed: dict[str, Any] | None = None
        if raw:
            try:
                decoded = json.loads(raw.decode("utf-8"))
                if isinstance(decoded, dict):
                    parsed = decoded
            except (UnicodeDecodeError, ValueError):
                parsed = None

        if status in FAILOVER_HTTP_STATUSES and len(endpoints) > 1:
            last_status = status
            last_body = parsed
            continue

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


def _resolve_timeout_seconds(env: Mapping[str, str]) -> float:
    raw = (env.get("MODELWARDEN_TIMEOUT_SECONDS") or "").strip()
    if raw:
        try:
            val = float(raw)
            if 0.2 <= val <= 3590.0:
                return val
        except ValueError:
            pass
    return DEFAULT_TIMEOUT_SECONDS


def parse_mode_duration(text: str) -> tuple[int | None, str | None]:
    """Parse duration such as `30m`, `8h`, `7d`, `1y`, or `forever`; empty defaults to 2h."""
    raw = (text or "").strip()
    if not raw:
        return MODE_DEFAULT_SECS, None
    if re.fullmatch(r"(?:forever|indefinite|indefinitely|permanent|unlimited)", raw, re.IGNORECASE):
        return MODE_MAX_SECS, None
    match = re.fullmatch(
        r"(\d+)\s*(m|min|mins|minute|minutes|h|hr|hrs|hour|hours|d|day|days|w|wk|wks|week|weeks|y|yr|yrs|year|years)",
        raw,
        re.IGNORECASE,
    )
    if not match:
        return None, f'"{raw[:40]}" is not a duration; use for example 30m, 8h, 7d or forever'
    secs = int(match.group(1)) * MODE_UNIT_SECS[match.group(2)[0].lower()]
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


def parse_slash_directive(text: Any) -> tuple[str, str] | None:
    """Detect a standalone `/modelwarden-*` directive line; returns `(command, args)` or None."""
    if not isinstance(text, str):
        return None
    stripped = text.strip()
    if not stripped or not stripped.startswith("/"):
        return None
    match = _SLASH_DIRECTIVE_RE.match(stripped)
    if not match:
        return None
    cmd = match.group(1).lower().replace("_", "-")
    args = (match.group(2) or "").strip()
    return cmd, args


def handle_slash_directive(
    command: str,
    args: str = "",
    *,
    session_id: str = "",
    env: Mapping[str, str] | None = None,
) -> tuple[bool, str]:
    """Execute a ModelWarden slash directive against the proxy."""
    environ = env if env is not None else os.environ
    sid = _effective_session_id(session_id, env=environ)
    cmd = command.lower().strip().lstrip("/").replace("_", "-")
    if cmd.startswith("modelwarden-"):
        cmd = cmd[len("modelwarden-") :]
    clean_args = (args or "").strip()

    extra_headers = {
        "x-modelwarden-client": HOOK_CLIENT,
        "x-modelwarden-session": sid,
    }

    if cmd == "status":
        if clean_args:
            return False, "ModelWarden: /modelwarden-status takes no arguments."
        endpoints = resolve_endpoints(environ)
        active = endpoints[0]["base_url"]
        reach = "does not answer"
        try:
            status, _body, active = request_with_failover(
                "GET",
                "/health",
                extra_headers=extra_headers,
                timeout_seconds=HEALTH_TIMEOUT_SECONDS,
                with_auth=False,
                env=environ,
            )
            reach = "answers" if status == 200 else f"answers with HTTP {status}"
        except HookError:
            pass
        try:
            _, key_source = resolve_client_key(endpoints[0], environ)
        except KeyResolutionError as exc:
            key_source = f"error ({exc})"
        offline_active = is_session_offline(sid, environ)
        fail_policy = "allow (MODELWARDEN_FAIL_OPEN is set)" if _env_truthy(environ, "MODELWARDEN_FAIL_OPEN") else "block (fail-closed)"
        return True, "\n".join(
            [
                "ModelWarden status",
                f"plugin: hermes/{PLUGIN_VERSION}",
                f"proxy: {reach} ({display_base_url(active)})",
                f"client key: {key_source}",
                f"if unreachable: {fail_policy}",
                f"session offline mode: {'active' if offline_active else 'off'}",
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
            "origin": "user_prompt_submit",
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

    if cmd in ("offline", "audit", "heuristics-only", "on"):
        if cmd == "on" and clean_args:
            return False, "ModelWarden: /modelwarden-on takes no arguments. Nothing changed."
        mode = cmd.replace("-", "_")
        body = {
            "client": HOOK_CLIENT,
            "session_id": sid,
            "mode": mode,
            "origin": "user_prompt_submit",
        }
        duration_secs: int | None = None
        if cmd != "on":
            duration_secs, err = parse_mode_duration(clean_args)
            if err is not None:
                return False, f"ModelWarden: {err}. Nothing changed."
            body["duration_secs"] = duration_secs
        if cmd == "offline":
            body["plugin_offline"] = 1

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
            return False, f"ModelWarden: {exc}, so the session mode was not changed."

        if status == 200 and isinstance(answer, Mapping) and answer.get("ok") is True:
            if cmd == "offline":
                raw_exp = answer.get("expires_at")
                exp = (
                    float(raw_exp)
                    if isinstance(raw_exp, (int, float)) and raw_exp > time.time()
                    else time.time() + float(duration_secs or MODE_DEFAULT_SECS)
                )
                set_session_offline(sid, exp, environ)
            else:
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

    return False, f"ModelWarden: unknown command '{command}'."


def _extract_recent_context(conversation_history: Any, user_message: Any) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    if isinstance(conversation_history, list):
        for msg in conversation_history[-MAX_CONTEXT_MESSAGES:]:
            if not isinstance(msg, Mapping):
                continue
            role = msg.get("role")
            if role not in ("user", "assistant"):
                continue
            content = msg.get("content")
            if isinstance(content, str) and content.strip():
                out.append({"role": role, "content": content[:MAX_CONTEXT_MESSAGE_CHARS]})
    if isinstance(user_message, str) and user_message.strip():
        text = user_message[:MAX_CONTEXT_MESSAGE_CHARS]
        if not out or out[-1] != {"role": "user", "content": text}:
            out.append({"role": "user", "content": text})
    return out[-MAX_CONTEXT_MESSAGES:]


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

    if is_session_offline(sid, environ):
        return None

    fail_open = _env_truthy(environ, "MODELWARDEN_FAIL_OPEN")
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

    timeout_seconds = _resolve_timeout_seconds(environ)
    payload: dict[str, Any] = {
        "client": HOOK_CLIENT,
        "plugin_version": PLUGIN_VERSION,
        "session_id": sid,
        "tool_name": canonical_name,
        "tool_input": canonical_input,
        "client_os": sys.platform,
        "client_deadline_ms": max(1, int(timeout_seconds * 1000)),
    }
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

    if not _env_falsy(environ, "MODELWARDEN_SEND_CONTEXT"):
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
        status, verdict, active_base = request_with_failover(
            "POST",
            "/v1/hooks/tool-call",
            payload=payload,
            extra_headers=extra_headers,
            timeout_seconds=timeout_seconds,
            with_auth=True,
            env=environ,
        )
    except HookError as exc:
        if is_session_offline(sid, environ):
            return None
        if fail_open:
            logger.warning("ModelWarden check failed (%s); MODELWARDEN_FAIL_OPEN=1 allowing call", exc)
            return None
        return _block_response(
            f"Blocked by ModelWarden (fail-closed): could not reach the safety proxy ({exc}). "
            "How to resolve: start or verify your ModelWarden proxy and client.json "
            "(or MODELWARDEN_CLIENT_FILE / MODELWARDEN_BASE_URL / MODELWARDEN_API_KEY), "
            "or enable /modelwarden-offline / MODELWARDEN_FAIL_OPEN=1 if authorized."
        )

    if status == 401:
        if fail_open:
            logger.warning("ModelWarden rejected client key (HTTP 401); MODELWARDEN_FAIL_OPEN=1 allowing call")
            return None
        return _block_response(
            f"Blocked by ModelWarden (fail-closed): proxy at {display_base_url(active_base)} rejected "
            "the client key (HTTP 401). How to resolve: verify client_key in client.json, "
            "MODELWARDEN_API_KEY, or MODELWARDEN_CLIENT_KEY_HELPER."
        )

    if status != 200 or not isinstance(verdict, Mapping):
        if fail_open:
            logger.warning("ModelWarden returned HTTP %s; MODELWARDEN_FAIL_OPEN=1 allowing call", status)
            return None
        return _block_response(
            f"Blocked by ModelWarden (fail-closed): proxy at {display_base_url(active_base)} returned "
            f"an invalid verdict (HTTP {status}). How to resolve: check ModelWarden proxy logs and health."
        )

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
    environ = env if env is not None else os.environ
    sid = _effective_session_id(session_id, task_id, env=environ)
    _remember_session(sid)

    if is_session_offline(sid, environ):
        return None
    if not isinstance(tool_name, str) or not tool_name.strip():
        return None

    canonical_name, _canonical_input, _unmapped = canonicalize_tool_call(tool_name, args)
    outcome = "ran"
    if isinstance(result, Mapping) and result.get("error"):
        outcome = "failed"
    elif isinstance(result, str) and '"error"' in result[:200]:
        try:
            parsed = json.loads(result)
            if isinstance(parsed, Mapping) and parsed.get("error"):
                outcome = "failed"
        except ValueError:
            pass

    payload: dict[str, Any] = {
        "client": HOOK_CLIENT,
        "plugin_version": PLUGIN_VERSION,
        "session_id": sid,
        "tool_name": canonical_name,
        "outcome": outcome,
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


def on_pre_llm_call(
    *,
    session_id: str = "",
    task_id: str = "",
    user_message: Any = None,
    conversation_history: Any = None,
    notice: Any = None,
    env: Mapping[str, str] | None = None,
    **_: Any,
) -> dict[str, str] | None:
    """Hermes `pre_llm_call` hook: handle `/modelwarden-*` directives and inject queued notices."""
    environ = env if env is not None else os.environ
    sid = _effective_session_id(session_id, task_id, env=environ)
    _remember_session(sid)

    if not _env_falsy(environ, "MODELWARDEN_SEND_CONTEXT"):
        recent = _extract_recent_context(conversation_history, user_message)
        if recent:
            with _STATE_LOCK:
                _RECENT_CONTEXT[sid] = recent

    context_parts: list[str] = []

    directive = parse_slash_directive(user_message)
    if directive is not None:
        cmd, cmd_args = directive
        _ok, message = handle_slash_directive(cmd, cmd_args, session_id=sid, env=environ)
        if message:
            context_parts.append(message)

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
    if event == "pre_llm_call":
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
            env=environ,
        )
    return None


def main() -> int:
    raw = sys.stdin.read(MAX_STDIN_BYTES + 1)
    if len(raw.encode("utf-8", errors="ignore")) > MAX_STDIN_BYTES:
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
