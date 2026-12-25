"""ModelWarden native plugin for Hermes Agent (`~/.hermes/plugins/modelwarden/`)."""

from __future__ import annotations

from typing import Any

from .modelwarden_hermes import (
    PLUGIN_VERSION,
    SLASH_COMMAND_DESCRIPTIONS,
    handle_slash_directive,
    on_post_tool_call,
    on_pre_llm_call,
    on_pre_tool_call,
)

__all__ = [
    "PLUGIN_VERSION",
    "on_pre_llm_call",
    "on_pre_tool_call",
    "on_post_tool_call",
    "register",
]


def _ctx_session_id(ctx: Any) -> str:
    """Best-effort lookup of the active Hermes CLI/agent session ID."""
    manager = getattr(ctx, "_manager", None)
    cli_ref = getattr(manager, "_cli_ref", None) if manager is not None else None
    if cli_ref is not None:
        direct = getattr(cli_ref, "session_id", None)
        if isinstance(direct, str) and direct.strip():
            return direct.strip()
        agent = getattr(cli_ref, "agent", None)
        agent_sid = getattr(agent, "session_id", None) if agent is not None else None
        if isinstance(agent_sid, str) and agent_sid.strip():
            return agent_sid.strip()
    return ""


def register(ctx: Any) -> None:
    """Register ModelWarden lifecycle hooks and slash commands with Hermes."""
    ctx.register_hook("pre_tool_call", on_pre_tool_call)
    ctx.register_hook("post_tool_call", on_post_tool_call)
    ctx.register_hook("pre_llm_call", on_pre_llm_call)

    register_cmd = getattr(ctx, "register_command", None)
    if callable(register_cmd):
        for cmd_name, (description, args_hint) in SLASH_COMMAND_DESCRIPTIONS.items():
            def _make_handler(name: str):
                def _handler(raw_args: str = "") -> str:
                    _ok, message = handle_slash_directive(
                        name,
                        raw_args or "",
                        session_id=_ctx_session_id(ctx),
                    )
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
