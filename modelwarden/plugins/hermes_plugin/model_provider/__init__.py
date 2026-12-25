"""ModelWarden model-provider profile for Hermes Agent.

Installed to `$HERMES_HOME/plugins/model-providers/modelwarden/` by `install.py`.
Exposes `modelwarden` (alias `mw`) in Hermes's provider/model picker with live
`/v1/models` discovery against the running local or configured ModelWarden proxy
and attaches `x-modelwarden-client: hermes` + `x-modelwarden-session` headers.
"""

from __future__ import annotations

import json
import logging
import os
import sys
import urllib.request
from pathlib import Path
from typing import Any

from providers import register_provider
from providers.base import ProviderProfile

logger = logging.getLogger(__name__)

DEFAULT_API_BASE = "http://127.0.0.1:3758/v1"


def _load_hermes_helper() -> Any:
    """Import sibling `modelwarden_hermes` from `$HERMES_HOME/plugins/modelwarden/` when present."""
    for candidate in (
        Path(__file__).resolve().parent.parent / "modelwarden_hermes.py",
        Path(__file__).resolve().parent.parent.parent / "modelwarden" / "modelwarden_hermes.py",
    ):
        if candidate.is_file():
            try:
                import importlib.util

                spec = importlib.util.spec_from_file_location("_mw_hermes_provider_helper", candidate)
                if spec is not None and spec.loader is not None:
                    mod = importlib.util.module_from_spec(spec)
                    spec.loader.exec_module(mod)
                    return mod
            except Exception as exc:
                logger.debug("modelwarden-provider helper load skipped: %s", exc)
    return None


def _resolve_live_base_and_key(
    api_key: str | None = None,
    env: dict[str, str] | None = None,
) -> tuple[str, str | None]:
    environ = env if env is not None else dict(os.environ)
    helper = _load_hermes_helper()
    if helper is not None:
        try:
            endpoints = helper.resolve_endpoints(environ)
            if endpoints:
                ep = endpoints[0]
                base = ep["base_url"].rstrip("/") + "/v1"
                key = (api_key or "").strip() or None
                if not key:
                    key, _ = helper.resolve_client_key(ep, environ)
                return base, key
        except Exception as exc:
            logger.debug("modelwarden-provider discovery fallback: %s", exc)

    raw_base = (environ.get("MODELWARDEN_BASE_URL") or "").strip().rstrip("/")
    if raw_base:
        base = raw_base if raw_base.endswith("/v1") else f"{raw_base}/v1"
    else:
        base = DEFAULT_API_BASE
    key = (
        (api_key or "").strip()
        or (environ.get("MODELWARDEN_CLIENT_API_KEY") or "").strip()
        or (environ.get("MODELWARDEN_API_KEY") or "").strip()
        or None
    )
    return base, key


class ModelWardenProviderProfile(ProviderProfile):
    """Hermes provider profile backed by a local or remote ModelWarden proxy."""

    def build_api_kwargs_extras(
        self,
        *,
        reasoning_config: dict | None = None,
        session_id: str | None = None,
        **context: Any,
    ) -> tuple[dict[str, Any], dict[str, Any]]:
        extra_headers: dict[str, str] = {"x-modelwarden-client": "hermes"}
        if isinstance(session_id, str) and session_id.strip():
            extra_headers["x-modelwarden-session"] = session_id.strip()
        return {}, {"extra_headers": extra_headers}

    def fetch_models(
        self,
        *,
        api_key: str | None = None,
        timeout: float = 8.0,
    ) -> list[str] | None:
        base, resolved_key = _resolve_live_base_and_key(api_key=api_key)
        url = base.rstrip("/") + "/models"
        req = urllib.request.Request(url)
        if resolved_key:
            req.add_header("Authorization", f"Bearer {resolved_key}")
        req.add_header("Accept", "application/json")
        req.add_header("x-modelwarden-client", "hermes")
        for k, v in self.default_headers.items():
            req.add_header(k, v)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                data = json.loads(resp.read().decode("utf-8"))
            items = data if isinstance(data, list) else data.get("data", [])
            return [m["id"] for m in items if isinstance(m, dict) and isinstance(m.get("id"), str) and m["id"].strip()]
        except Exception as exc:
            logger.debug("fetch_models(modelwarden): %s", exc)
            return None


modelwarden_profile = ModelWardenProviderProfile(
    name="modelwarden",
    aliases=("mw",),
    display_name="ModelWarden",
    description="ModelWarden local safety proxy (dynamic /v1/models routing)",
    signup_url="https://modelwarden.ai",
    env_vars=("MODELWARDEN_API_KEY", "MODELWARDEN_BASE_URL"),
    base_url=DEFAULT_API_BASE,
    auth_type="api_key",
    default_headers={"x-modelwarden-client": "hermes"},
)

register_provider(modelwarden_profile)
