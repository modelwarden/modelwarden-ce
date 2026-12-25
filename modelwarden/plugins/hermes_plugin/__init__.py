"""ModelWarden native plugin for Hermes Agent (`~/.hermes/plugins/modelwarden/`)."""

from __future__ import annotations

import logging
from typing import Any

from .modelwarden_hermes import (
    PLUGIN_VERSION,
    SLASH_COMMAND_DESCRIPTIONS,
    handle_slash_directive,
    on_post_tool_call,
    on_pre_llm_call,
    on_pre_tool_call,
    on_session_end,
    on_subagent_stop,
    on_transform_tool_result,
    resolve_endpoints,
)

logger = logging.getLogger(__name__)

__all__ = [
    "PLUGIN_VERSION",
    "on_pre_llm_call",
    "on_pre_tool_call",
    "on_post_tool_call",
    "on_transform_tool_result",
    "on_session_end",
    "on_subagent_stop",
    "register",
]


def _ctx_cli_ref(ctx: Any) -> Any:
    manager = getattr(ctx, "_manager", None)
    return getattr(manager, "_cli_ref", None) if manager is not None else None


def _ctx_session_id(ctx: Any) -> str:
    """Best-effort lookup of the active Hermes CLI/agent session ID."""
    cli_ref = _ctx_cli_ref(ctx)
    if cli_ref is not None:
        direct = getattr(cli_ref, "session_id", None)
        if isinstance(direct, str) and direct.strip():
            return direct.strip()
        agent = getattr(cli_ref, "agent", None)
        agent_sid = getattr(agent, "session_id", None) if agent is not None else None
        if isinstance(agent_sid, str) and agent_sid.strip():
            return agent_sid.strip()
    return ""


def _agent_uses_modelwarden_route(agent: Any) -> bool:
    provider = str(getattr(agent, "provider", "") or "").strip().lower()
    if provider in ("modelwarden", "mw"):
        return True
    base_url = str(getattr(agent, "base_url", "") or "").strip().rstrip("/")
    if not base_url:
        return False
    if base_url.endswith("/v1"):
        base_url = base_url[:-3].rstrip("/")
    try:
        mw_origins = {ep["base_url"].rstrip("/") for ep in resolve_endpoints()}
        return base_url in mw_origins
    except Exception:
        return False


def _maybe_handle_route_failover(ctx: Any, canonical_cmd: str) -> str:
    """When `/mw disable` runs while Hermes's LLM route itself points to ModelWarden,
    switch to a configured fallback provider if available (and restore on `/mw enable`),
    or emit a clear `/model` hint without mutating the user's `~/.hermes/config.yaml`."""
    cli_ref = _ctx_cli_ref(ctx)
    agent = getattr(cli_ref, "agent", None) if cli_ref is not None else None
    if agent is None:
        return ""

    if canonical_cmd in ("offline", "offline-all"):
        if not _agent_uses_modelwarden_route(agent):
            return ""
        try:
            from agent.agent_runtime_helpers import switch_model
            from hermes_cli.config import load_config

            cfg = load_config() or {}
            fallbacks = cfg.get("fallback_providers")
            if isinstance(fallbacks, list):
                for entry in fallbacks:
                    if not isinstance(entry, dict):
                        continue
                    fb_prov = str(entry.get("provider") or "").strip()
                    fb_model = str(entry.get("model") or "").strip()
                    if fb_prov and fb_model and fb_prov.lower() not in ("modelwarden", "mw"):
                        saved = {
                            "provider": getattr(agent, "provider", ""),
                            "model": getattr(agent, "model", ""),
                            "base_url": getattr(agent, "base_url", ""),
                            "api_mode": getattr(agent, "api_mode", ""),
                        }
                        switch_model(
                            agent,
                            fb_model,
                            fb_prov,
                            base_url=str(entry.get("base_url") or ""),
                        )
                        setattr(agent, "_mw_saved_route", saved)
                        return (
                            f"\nLLM route also switched to fallback provider '{fb_prov}' ({fb_model}) "
                            "for this session; run '/mw enable' to restore ModelWarden."
                        )
        except Exception as exc:
            logger.debug("ModelWarden LLM route fallback skipped: %s", exc)
        return (
            "\nNote: your active Hermes LLM model also routes through ModelWarden; "
            "run '/model' to pick a direct provider if ModelWarden's LLM proxy is unreachable."
        )

    if canonical_cmd in ("on", "on-all"):
        saved = getattr(agent, "_mw_saved_route", None)
        if isinstance(saved, dict) and saved.get("provider") and saved.get("model"):
            try:
                from agent.agent_runtime_helpers import switch_model

                switch_model(
                    agent,
                    str(saved["model"]),
                    str(saved["provider"]),
                    base_url=str(saved.get("base_url") or ""),
                    api_mode=str(saved.get("api_mode") or ""),
                )
                delattr(agent, "_mw_saved_route")
                return f"\nLLM route restored to '{saved['provider']}' ({saved['model']})."
            except Exception as exc:
                logger.debug("ModelWarden LLM route restore skipped: %s", exc)
    return ""


def _canonical_subcommand(cmd_name: str, raw_args: str) -> str:
    clean = cmd_name.lower().strip().lstrip("/").replace("_", "-")
    if clean == "mw":
        head = (raw_args or "").strip().split(None, 1)[0].lower().replace("_", "-") if (raw_args or "").strip() else ""
        clean = head
    elif clean.startswith("modelwarden-"):
        clean = clean[len("modelwarden-") :]
    elif clean.startswith("mw-"):
        clean = clean[len("mw-") :]
    if clean in ("disable", "disable-all", "offline-all"):
        return "offline"
    if clean in ("enable", "enable-all", "on-all"):
        return "on"
    return clean


def register(ctx: Any) -> None:
    """Register ModelWarden lifecycle hooks, slash commands, and `hermes mw` CLI command."""
    ctx.register_hook("pre_tool_call", on_pre_tool_call)
    ctx.register_hook("post_tool_call", on_post_tool_call)
    ctx.register_hook("transform_tool_result", on_transform_tool_result)
    ctx.register_hook("pre_llm_call", on_pre_llm_call)

    inject_fn = getattr(ctx, "inject_message", None)

    def _bound_session_end(**kwargs: Any) -> Any:
        if callable(inject_fn):
            kwargs.setdefault("inject_fn", lambda msg: inject_fn(msg, role="user"))
        return on_session_end(**kwargs)

    _bound_session_end.__name__ = "on_session_end"
    ctx.register_hook("on_session_end", _bound_session_end)
    ctx.register_hook("subagent_stop", on_subagent_stop)

    register_cmd = getattr(ctx, "register_command", None)
    if callable(register_cmd):
        for cmd_name, (description, args_hint) in SLASH_COMMAND_DESCRIPTIONS.items():
            def _make_handler(name: str):
                def _handler(raw_args: str = "") -> str:
                    ok, message = handle_slash_directive(
                        name,
                        raw_args or "",
                        session_id=_ctx_session_id(ctx),
                        origin="hermes_command",
                    )
                    if ok:
                        canonical = _canonical_subcommand(name, raw_args or "")
                        extra = _maybe_handle_route_failover(ctx, canonical)
                        if extra:
                            message = f"{message}{extra}"
                    return message

                _handler.__name__ = f"cmd_{name.replace('-', '_')}"
                return _handler

            try:
                register_cmd(
                    cmd_name,
                    _make_handler(cmd_name),
                    description=description,
                    args_hint=args_hint,
                )
            except TypeError:
                # Backward compatibility with older Hermes PluginContext.register_command
                # signatures that omit `args_hint`.
                register_cmd(
                    cmd_name,
                    _make_handler(cmd_name),
                    description=description,
                )

    register_cli = getattr(ctx, "register_cli_command", None)
    if callable(register_cli):
        def _setup_mw_cli(parser: Any) -> None:
            parser.add_argument(
                "mw_args",
                nargs="*",
                help="Subcommand and optional duration (e.g. disable 2h, enable, status, refresh, audit 2h, goal ...)",
            )

        def _handle_mw_cli(args: Any) -> int:
            tokens = list(getattr(args, "mw_args", None) or [])
            raw = " ".join(tokens).strip()
            ok, message = handle_slash_directive(
                "mw",
                raw,
                session_id="",
                origin="hermes_command",
                apply_global=True,
            )
            print(message)
            return 0 if ok else 1

        try:
            register_cli(
                "mw",
                "Control ModelWarden for Hermes (disable <xhours>, enable, status, refresh, goal)",
                _setup_mw_cli,
                handler_fn=_handle_mw_cli,
                description="Manage ModelWarden checks for Hermes (including local emergency disable when ModelWarden is down).",
            )
        except Exception as exc:
            logger.debug("register_cli_command(mw) skipped: %s", exc)
