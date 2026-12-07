#!/usr/bin/env python3
"""Deterministic unit & wire tests for Codex plugin correlation headers,
bounded soft-restart resilience, and structured deny/ask formatting."""

from __future__ import annotations

import http.client
import io
import json
import os
import socket
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

PLUGIN_DIR = Path(__file__).resolve().parents[1]
HOOKS_DIR = PLUGIN_DIR / "hooks"
if str(HOOKS_DIR) not in sys.path:
    sys.path.insert(0, str(HOOKS_DIR))

import modelwarden_hook as hook  # noqa: E402


def _reserve_closed_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


class _MockProxy:
    def __init__(self, handler_fn: Any, port: int = 0) -> None:
        self.requests: list[dict[str, Any]] = []
        proxy = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(length) if length > 0 else b""
                body = json.loads(raw.decode("utf-8")) if raw else None
                headers = {k.lower(): v for k, v in self.headers.items()}
                proxy.requests.append({"method": "POST", "path": self.path, "headers": headers, "body": body})
                status, payload, content_type = handler_fn(self.path, headers, body, len(proxy.requests))
                data = payload.encode("utf-8") if isinstance(payload, str) else json.dumps(payload).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

        self.server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
        self.port = int(self.server.server_address[1])
        self.url = f"http://127.0.0.1:{self.port}"
        self._thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self._thread.start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


class CorrelationAndResilienceTests(unittest.TestCase):
    def _enable_codex_home(self, root: Path, base_url: str) -> dict[str, str]:
        codex_dir = root / "codex_home"
        mw_dir = codex_dir / "modelwarden"
        mw_dir.mkdir(parents=True, mode=0o700)
        state_file = mw_dir / "hooks.json"
        state_file.write_text(
            json.dumps({"schema_version": 1, "mode": "hooks", "base_url": base_url}),
            encoding="utf-8",
        )
        os.chmod(state_file, 0o600)
        return {
            "CODEX_HOME": str(codex_dir),
            "HOME": str(root),
            "MODELWARDEN_DISCOVERY_FILE": str(root / "absent-client.json"),
        }

    def test_correlation_headers_direct_mapped_sanitized_and_secret_free(self) -> None:
        with tempfile.TemporaryDirectory(prefix="mw-codex-corr-") as tmp:
            root = Path(tmp)
            client_json = root / "client.json"
            client_json.write_text(
                json.dumps(
                    {
                        "version": 1,
                        "base_url": "http://127.0.0.1:3758",
                        "pid": os.getpid(),
                        "env_context_map": {
                            "terminal_id": "TMUX_PANE",
                            "terminal_generation": "TERM_GEN_ID",
                            "run_id": "GITHUB_RUN_ID",
                            "agent_label": "AGENT_ROLE",
                            "client_pid": "HOST_PID",
                            "tty_dev": "SSH_TTY",
                            "ignored_extra": "UNRELATED_ENV",
                        },
                    }
                ),
                encoding="utf-8",
            )
            os.chmod(client_json, 0o600)

            env = {
                "MODELWARDEN_DISCOVERY_FILE": str(client_json),
                "TMUX_PANE": "  %21\r\nX-Injected: bad\x00  ",
                "TERM_GEN_ID": "gen-5",
                "GITHUB_RUN_ID": "run-" + "x" * 200,
                "AGENT_ROLE": "codex-worker",
                "HOST_PID": "61234",
                "SSH_TTY": "/dev/pts/8\x07",
                "UNRELATED_ENV": "must-not-leak-1",
                "UNMAPPED_SECRET": "must-not-leak-2",
            }
            headers = hook.correlation_headers(env)
            self.assertEqual(headers["X-ModelWarden-Terminal-Id"], "%21X-Injected: bad")
            self.assertEqual(headers["X-ModelWarden-Terminal-Generation"], "gen-5")
            self.assertEqual(len(headers["X-ModelWarden-Run-Id"]), 128)
            self.assertEqual(headers["X-ModelWarden-Agent-Label"], "codex-worker")
            self.assertEqual(headers["X-ModelWarden-Client-Pid"], "61234")
            self.assertEqual(headers["X-ModelWarden-Tty-Dev"], "/dev/pts/8")
            self.assertEqual(len(headers), 6)
            self.assertNotIn("must-not-leak-", json.dumps(headers))

            # Direct MODELWARDEN_* wins; bad PID falls back to numeric parent/fallback PID; empty omitted.
            direct = hook.correlation_headers(
                {
                    **env,
                    "MODELWARDEN_TERMINAL_ID": "direct-id",
                    "MODELWARDEN_CLIENT_PID": "non-numeric",
                    "HOST_PID": "also-bad",
                    "SSH_TTY": " \x00\n\t ",
                },
                fallback_pid=9988,
            )
            self.assertEqual(direct["X-ModelWarden-Terminal-Id"], "direct-id")
            self.assertEqual(direct["X-ModelWarden-Client-Pid"], "9988")
            self.assertNotIn("X-ModelWarden-Tty-Dev", direct)

            # Secret-looking env var names are refused from env_context_map.
            secret_json = root / "secret-client.json"
            secret_json.write_text(
                json.dumps(
                    {
                        "version": 1,
                        "env_context_map": {
                            "terminal_id": "OPENAI_API_KEY",
                            "run_id": "GITHUB_TOKEN",
                            "agent_label": "DB_PASSWORD",
                        },
                    }
                ),
                encoding="utf-8",
            )
            os.chmod(secret_json, 0o600)
            self.assertEqual(hook.read_env_context_map({"MODELWARDEN_DISCOVERY_FILE": str(secret_json)}), {})

    def test_correlation_headers_forward_on_tool_call_outcome_and_session_mode(self) -> None:
        def handler(path: str, _headers: dict[str, str], _body: Any, _count: int) -> tuple[int, Any, str]:
            if path == "/v1/hooks/session-mode":
                return 200, {"ok": True, "message": "Audit enabled."}, "application/json"
            if path == "/v1/hooks/tool-call":
                return 200, {"decision": "none"}, "application/json"
            return 200, {"ok": True}, "application/json"

        proxy = _MockProxy(handler)
        try:
            with tempfile.TemporaryDirectory(prefix="mw-codex-corr-wire-") as tmp:
                root = Path(tmp)
                env = self._enable_codex_home(root, proxy.url)
                client_json = root / "client.json"
                client_json.write_text(
                    json.dumps(
                        {
                            "version": 1,
                            "base_url": proxy.url,
                            "pid": os.getpid(),
                            "env_context_map": {
                                "terminal_id": "TMUX_PANE",
                                "run_id": "CI_RUN_ID",
                            },
                        }
                    ),
                    encoding="utf-8",
                )
                os.chmod(client_json, 0o600)
                env.update(
                    {
                        "MODELWARDEN_DISCOVERY_FILE": str(client_json),
                        "TMUX_PANE": "%7",
                        "CI_RUN_ID": "job-44",
                        "MODELWARDEN_TERMINAL_GENERATION": "2",
                        "MODELWARDEN_AGENT_LABEL": "agent-\r\none",
                        "MODELWARDEN_CLIENT_PID": "4321",
                        "MODELWARDEN_TTY_DEV": "/dev/pts/5",
                        "SECRET_UNMAPPED": "do-not-send",
                    }
                )

                pre = hook.pre_tool_use(
                    json.dumps({"session_id": "codex-corr-1", "tool_name": "Bash", "tool_input": {"command": "echo ok"}}),
                    env,
                )
                self.assertIsNone(pre)

                hook.tool_outcome(
                    json.dumps({"session_id": "codex-corr-1", "tool_use_id": "tu-1", "tool_name": "Bash"}),
                    env,
                )

                mode = hook.user_prompt_submit(
                    json.dumps({"session_id": "codex-corr-1", "prompt": "modelwarden: audit 30m"}),
                    env,
                )
                self.assertEqual(mode["decision"], "block")

                self.assertEqual(len(proxy.requests), 3)
                for req in proxy.requests:
                    hdrs = req["headers"]
                    self.assertEqual(hdrs.get("x-modelwarden-terminal-id"), "%7", req["path"])
                    self.assertEqual(hdrs.get("x-modelwarden-terminal-generation"), "2", req["path"])
                    self.assertEqual(hdrs.get("x-modelwarden-run-id"), "job-44", req["path"])
                    self.assertEqual(hdrs.get("x-modelwarden-agent-label"), "agent-one", req["path"])
                    self.assertEqual(hdrs.get("x-modelwarden-client-pid"), "4321", req["path"])
                    self.assertEqual(hdrs.get("x-modelwarden-tty-dev"), "/dev/pts/5", req["path"])
                    self.assertNotIn("do-not-send", json.dumps(hdrs))
        finally:
            proxy.close()

    def test_soft_restart_retry_unit_invariants(self) -> None:
        slept: list[float] = []
        attempts = 0

        def attempt_fn(_idx: int, _state: dict[str, bool]) -> tuple[int, bytes]:
            nonlocal attempts
            attempts += 1
            if attempts == 1:
                raise ConnectionRefusedError("connection refused")
            if attempts == 2:
                raise http.client.RemoteDisconnected("remote closed during restart")
            return 200, b'{"decision":"none"}'

        status, body = hook.with_soft_restart_retry(attempt_fn, retry_ms=40, sleep=slept.append)
        self.assertEqual((status, body), (200, b'{"decision":"none"}'))
        self.assertEqual(attempts, 3)
        self.assertEqual(len(slept), 2)

        # Post-response error NEVER retries.
        post_attempts = 0

        def post_response_error(_idx: int, state: dict[str, bool]) -> tuple[int, bytes]:
            nonlocal post_attempts
            post_attempts += 1
            state["response_received"] = True
            raise ConnectionResetError("reset mid-body")

        with self.assertRaises(ConnectionResetError):
            hook.with_soft_restart_retry(post_response_error, retry_ms=40, sleep=lambda _s: None)
        self.assertEqual(post_attempts, 1)

        # Retry budget is strictly clamped <= 2500ms.
        budget, _delays = hook.resolve_soft_restart_retry_config(99999)
        self.assertEqual(budget, hook.SOFT_RESTART_MAX_ELAPSED_MS)

    def test_soft_restart_transient_recovery_permanent_down_and_no_http_500_retry(self) -> None:
        with tempfile.TemporaryDirectory(prefix="mw-codex-retry-") as tmp:
            root = Path(tmp)

            # 1. Transient ConnectionRefusedError recovery when server binds on attempt 2.
            port = _reserve_closed_port()
            late_proxy_holder: list[_MockProxy] = []

            def start_late() -> None:
                time.sleep(0.03)
                late_proxy_holder.append(
                    _MockProxy(lambda _p, _h, _b, _c: (200, {"decision": "none"}, "application/json"), port=port)
                )

            starter = threading.Thread(target=start_late, daemon=True)
            starter.start()
            try:
                env = self._enable_codex_home(root, f"http://127.0.0.1:{port}")
                env["MODELWARDEN_SOFT_RESTART_RETRY_MS"] = "20,40,80,120"
                result = hook.pre_tool_use(
                    json.dumps({"session_id": "codex-soft-1", "tool_name": "Bash", "tool_input": {"command": "echo ok"}}),
                    env,
                )
                self.assertIsNone(result)
                starter.join(timeout=2.0)
                self.assertEqual(len(late_proxy_holder), 1)
                self.assertEqual(len(late_proxy_holder[0].requests), 1)
            finally:
                starter.join(timeout=2.0)
                for p in late_proxy_holder:
                    p.close()

            # 2. Permanent-down fails closed cleanly within bounded retry window.
            closed_port = _reserve_closed_port()
            down_root = root / "down"
            down_root.mkdir()
            down_env = self._enable_codex_home(down_root, f"http://127.0.0.1:{closed_port}")
            down_env["MODELWARDEN_SOFT_RESTART_RETRY_MS"] = "30"
            stdout_buf = io.StringIO()
            t0 = time.monotonic()
            rc = hook.main(
                ["pre-tool-use"],
                stdin=io.StringIO(
                    json.dumps({"session_id": "codex-down-1", "tool_name": "Bash", "tool_input": {"command": "echo fail"}})
                ),
                stdout=stdout_buf,
                env=down_env,
                exit_fn=lambda _c: None,
                hard_exit_fn=lambda _c: None,
            )
            elapsed = time.monotonic() - t0
            self.assertEqual(rc, 0)
            parsed = json.loads(stdout_buf.getvalue())
            self.assertEqual(parsed["hookSpecificOutput"]["permissionDecision"], "deny")
            self.assertIn("unreachable", parsed["hookSpecificOutput"]["permissionDecisionReason"])
            self.assertIn("fail-closed", parsed["hookSpecificOutput"]["permissionDecisionReason"])
            self.assertLess(elapsed, 2.0)

            # 3. HTTP 500 with raw HTML NEVER retries and NEVER echoes HTML.
            err_proxy = _MockProxy(lambda _p, _h, _b, _c: (500, "<html><body>500 error</body></html>", "text/html"))
            try:
                err_root = root / "err500"
                err_root.mkdir()
                err_env = self._enable_codex_home(err_root, err_proxy.url)
                err_env["MODELWARDEN_SOFT_RESTART_RETRY_MS"] = "30"
                stdout_500 = io.StringIO()
                hook.main(
                    ["pre-tool-use"],
                    stdin=io.StringIO(
                        json.dumps({"session_id": "codex-500", "tool_name": "Bash", "tool_input": {"command": "echo 500"}})
                    ),
                    stdout=stdout_500,
                    env=err_env,
                    exit_fn=lambda _c: None,
                    hard_exit_fn=lambda _c: None,
                )
                self.assertEqual(len(err_proxy.requests), 1, "HTTP 500 must NEVER retry")
                out = json.loads(stdout_500.getvalue())
                self.assertEqual(out["hookSpecificOutput"]["permissionDecision"], "deny")
                self.assertIn("HTTP 500", out["hookSpecificOutput"]["permissionDecisionReason"])
                self.assertNotIn("<html>", out["hookSpecificOutput"]["permissionDecisionReason"])
            finally:
                err_proxy.close()

    def test_structured_deny_and_ask_formatting(self) -> None:
        self.assertEqual(
            hook.format_structured_reason(
                {"code": "policy_denied", "rule_id": "rm_rf_root", "reason": "Recursive delete blocked"}
            ),
            "[rm_rf_root] Recursive delete blocked (code: policy_denied)",
        )
        self.assertEqual(
            hook.format_structured_reason({"code": "license_required", "reason": "Licence required"}),
            "Licence required",
        )

        def handler(_p: str, _h: dict[str, str], body: Any, _c: int) -> tuple[int, Any, str]:
            if body.get("tool_input", {}).get("command") == "ask-cmd":
                return (
                    200,
                    {
                        "decision": "ask",
                        "code": "confirm_required",
                        "rule_id": "git_force_push",
                        "reason": "Force push rewrites remote history",
                    },
                    "application/json",
                )
            return (
                200,
                {
                    "decision": "deny",
                    "code": "extension_denied",
                    "rule_id": "ext.no_prod_deploy",
                    "reason": "Production deploy blocked",
                },
                "application/json",
            )

        proxy = _MockProxy(handler)
        try:
            with tempfile.TemporaryDirectory(prefix="mw-codex-struct-") as tmp:
                env = self._enable_codex_home(Path(tmp), proxy.url)
                deny_out = hook.pre_tool_use(
                    json.dumps({"session_id": "codex-s1", "tool_name": "Bash", "tool_input": {"command": "deploy"}}),
                    env,
                )
                self.assertEqual(deny_out["hookSpecificOutput"]["permissionDecision"], "deny")
                self.assertEqual(
                    deny_out["hookSpecificOutput"]["permissionDecisionReason"],
                    "Blocked by ModelWarden: [ext.no_prod_deploy] Production deploy blocked (code: extension_denied)",
                )

                ask_out = hook.pre_tool_use(
                    json.dumps({"session_id": "codex-s2", "tool_name": "Bash", "tool_input": {"command": "ask-cmd"}}),
                    env,
                )
                self.assertEqual(ask_out["hookSpecificOutput"]["permissionDecision"], "deny")
                self.assertIn(
                    "[git_force_push] Force push rewrites remote history (code: confirm_required)",
                    ask_out["hookSpecificOutput"]["permissionDecisionReason"],
                )
        finally:
            proxy.close()


if __name__ == "__main__":
    unittest.main()
