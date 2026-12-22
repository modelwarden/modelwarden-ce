#!/usr/bin/env python3
"""Read the bounded, package-local defaults used by ModelWarden Codex tools."""

from __future__ import annotations

import json
import os
import re
import stat
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit


FALLBACK_BASE_URL = "http://127.0.0.1:3758"
DEFAULTS_PATH = Path(__file__).resolve().parent.parent / "modelwarden-defaults.json"
MAX_DEFAULTS_BYTES = 4096
_IPV4_OCTET_RE = re.compile(r"^(?:0|[1-9][0-9]{0,2})$")


def _is_canonical_ipv4(host: str) -> bool:
    parts = host.split(".")
    if len(parts) != 4:
        return False
    for part in parts:
        if not _IPV4_OCTET_RE.fullmatch(part):
            return False
        if int(part) > 255:
            return False
    return True


def _is_loopback_host(hostname: str) -> bool:
    host = hostname.lower().strip("[]").rstrip(".")
    if host in {"localhost", "::1"}:
        return True
    if _is_canonical_ipv4(host) and host.startswith("127."):
        return True
    return False


def _valid_base_url(value: Any) -> str | None:
    if not isinstance(value, str) or not value or any(char.isspace() for char in value):
        return None
    try:
        parsed = urlsplit(value)
        _ = parsed.port
    except ValueError:
        return None
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        return None
    if parsed.username is not None or parsed.password is not None:
        return None
    if parsed.query or parsed.fragment or parsed.path not in {"", "/", "/v1", "/v1/"}:
        return None
    # R5-12 / R6-12: restrict packaged default HTTP URLs strictly to loopback.
    if parsed.scheme == "http" and not _is_loopback_host(parsed.hostname):
        return None
    return value.rstrip("/")


def packaged_base_url() -> str:
    """Return a validated packaged default, falling back to local ModelWarden."""
    fd = None
    try:
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        fd = os.open(DEFAULTS_PATH, flags)
        metadata = os.fstat(fd)
        if not stat.S_ISREG(metadata.st_mode):
            return FALLBACK_BASE_URL
        if os.name != "nt" and hasattr(os, "geteuid"):
            if metadata.st_uid != os.geteuid() or (metadata.st_mode & 0o022) != 0:
                return FALLBACK_BASE_URL
        if metadata.st_size > MAX_DEFAULTS_BYTES:
            return FALLBACK_BASE_URL
        chunks = []
        remaining = MAX_DEFAULTS_BYTES + 1
        while remaining > 0:
            chunk = os.read(fd, remaining)
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        raw = b"".join(chunks)
        if len(raw) > MAX_DEFAULTS_BYTES:
            return FALLBACK_BASE_URL
        value = json.loads(raw)
    except (OSError, ValueError, TypeError):
        return FALLBACK_BASE_URL
    finally:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
    if not isinstance(value, dict) or set(value) != {"schema_version", "base_url"}:
        return FALLBACK_BASE_URL
    if value.get("schema_version") != 1:
        return FALLBACK_BASE_URL
    return _valid_base_url(value.get("base_url")) or FALLBACK_BASE_URL


if __name__ == "__main__":
    print(packaged_base_url())
