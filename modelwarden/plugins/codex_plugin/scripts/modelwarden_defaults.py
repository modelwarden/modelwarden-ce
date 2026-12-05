#!/usr/bin/env python3
"""Read the bounded, package-local defaults used by ModelWarden Codex tools."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit


FALLBACK_BASE_URL = "http://127.0.0.1:3758"
DEFAULTS_PATH = Path(__file__).resolve().parent.parent / "modelwarden-defaults.json"
MAX_DEFAULTS_BYTES = 4096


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
    return value.rstrip("/")


def packaged_base_url() -> str:
    """Return a validated packaged default, falling back to local ModelWarden."""

    try:
        if DEFAULTS_PATH.is_symlink() or not DEFAULTS_PATH.is_file():
            return FALLBACK_BASE_URL
        raw = DEFAULTS_PATH.read_bytes()
        if len(raw) > MAX_DEFAULTS_BYTES:
            return FALLBACK_BASE_URL
        value = json.loads(raw)
    except (OSError, ValueError, TypeError):
        return FALLBACK_BASE_URL
    if not isinstance(value, dict) or set(value) != {"schema_version", "base_url"}:
        return FALLBACK_BASE_URL
    if value.get("schema_version") != 1:
        return FALLBACK_BASE_URL
    return _valid_base_url(value.get("base_url")) or FALLBACK_BASE_URL


if __name__ == "__main__":
    print(packaged_base_url())
