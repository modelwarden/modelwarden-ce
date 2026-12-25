#!/usr/bin/env python3
"""Comprehensive tests for the ModelWarden Hermes Agent plugin (`plugins/hermes_plugin/`)."""

from __future__ import annotations

import http.server
import importlib.util
import json
import os
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
import types
import unittest
from pathlib import Path
from typing import Any, Callable

PLUGIN_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PLUGIN_DIR))

import install as hermes_install  # noqa: E402
import modelwarden_hermes as mw  # noqa: E402


class MockProxyServer:
    """Real local ThreadingHTTPServer recording requests and returning programmable verdicts."""

    def __init__(self, handler_fn: Callable[[str, str, dict[str, str], Any], tuple[int, Any]]) -> None:
        self.handler_fn = handler_fn
        self.requests: list[dict[str, Any]] = []
        self._lock = threading.Lock()
        outer = self

        class _Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                pass

            def _handle(self, method: str) -> None:
                length = int(self.headers.get("Content-Length") or "0")
                raw = self.rfile.read(length) if length > 0 else b""
                body: Any = None
                if raw:
                    try:
                        body = json.loads(raw.decode("utf-8"))
                    except ValueError:
                        body = raw.decode("utf-8", errors="replace")
                headers_lower = {k.lower(): v for k, v in self.headers.items()}
                with outer._lock:
                    outer.requests.append(
                        {
                            "method": method,
                            "path": self.path,
                            "headers": headers_lower,
                            "body": body,
                        }
                    )
                status, resp_body = outer.handler_fn(method, self.path, headers_lower, body)
                encoded = (
                    json.dumps(resp_body).encode("utf-8")
                    if isinstance(resp_body, (dict, list))
                    else str(resp_body).encode("utf-8")
                )
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(encoded)))
                self.end_headers()
                self.wfile.write(encoded)

            def do_GET(self) -> None:  # noqa: N802
                self._handle("GET")

            def do_POST(self) -> None:  # noqa: N802
                self._handle("POST")

        self._server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.port = self._server.server_address[1]
        self.base_url = f"http://127.0.0.1:{self.port}"
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()

    def close(self) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=3.0)


def _unused_local_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _write_client_json(
    directory: Path,
    doc: dict[str, Any],
    *,
    filename: str = "client.json",
    mode: int = 0o600,
) -> Path:
    path = directory / filename
    path.write_text(json.dumps(doc), encoding="utf-8")
    if sys.platform != "win32":
        os.chmod(path, mode)
    return path


def _load_hermes_package_module() -> types.ModuleType:
    """Load `hermes_plugin/__init__.py` the exact way Hermes `PluginManager._load_directory_module` does."""
    ns_name = "hermes_plugins"
    if ns_name not in sys.modules:
        ns_pkg = types.ModuleType(ns_name)
        ns_pkg.__path__ = []  # type: ignore[attr-defined]
        ns_pkg.__package__ = ns_name
        sys.modules[ns_name] = ns_pkg

    mod_name = "hermes_plugins.modelwarden"
    spec = importlib.util.spec_from_file_location(
        mod_name,
        PLUGIN_DIR / "__init__.py",
        submodule_search_locations=[str(PLUGIN_DIR)],
    )
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    mod.__package__ = mod_name
    mod.__path__ = [str(PLUGIN_DIR)]  # type: ignore[attr-defined]
    sys.modules[mod_name] = mod
    spec.loader.exec_module(mod)
    return mod


class HermesPluginTests(unittest.TestCase):
    def setUp(self) -> None:
        mw._reset_state_for_tests()
        self.tmp = tempfile.TemporaryDirectory()
        self.tmp_path = Path(self.tmp.name)
        self.state_file = self.tmp_path / "hermes-state.json"

    def tearDown(self) -> None:
        mw._reset_state_for_tests()
        self.tmp.cleanup()

    def _base_env(self, **extra: str) -> dict[str, str]:
        env = {
            "PATH": os.environ.get("PATH", ""),
            "HOME": str(self.tmp_path),
            "HERMES_HOME": str(self.tmp_path / ".hermes"),
            "MODELWARDEN_HERMES_STATE_FILE": str(self.state_file),
            "MODELWARDEN_TIMEOUT_SECONDS": "5",
        }
        env.update(extra)
        return env

    def _run_shell_hook(self, payload: dict[str, Any] | str, env: dict[str, str]) -> subprocess.CompletedProcess[str]:
        stdin_text = payload if isinstance(payload, str) else json.dumps(payload)
        return subprocess.run(
            [sys.executable, str(PLUGIN_DIR / "modelwarden_hermes.py")],
            input=stdin_text,
            capture_output=True,
            text=True,
            env=env,
            timeout=15,
            check=False,
        )

    def test_allow_and_tool_canonicalization_native_and_shell_hook(self) -> None:
        proxy = MockProxyServer(lambda _m, _p, _h, _b: (200, {"decision": "none"}))
        self.addCleanup(proxy.close)

        client_file = _write_client_json(
            self.tmp_path,
            {
                "version": 1,
                "base_url": proxy.base_url,
                "pid": os.getpid(),
                "client_key": {"kind": "none"},
            },
        )
        env = self._base_env(MODELWARDEN_CLIENT_FILE=str(client_file))

        cases = [
            ("terminal", {"command": "git status", "workdir": "/tmp"}, "Bash", {"command": "git status", "workdir": "/tmp"}, False),
            ("read_file", {"path": "README.md", "offset": 1, "limit": 50}, "Read", {"path": "README.md", "file_path": "README.md", "offset": 1, "limit": 50}, False),
            ("write_file", {"path": "out.txt", "content": "hello"}, "Write", {"path": "out.txt", "file_path": "out.txt", "content": "hello"}, False),
            ("patch", {"mode": "replace", "path": "app.py", "old_string": "a", "new_string": "b"}, "Edit", {"mode": "replace", "path": "app.py", "file_path": "app.py", "old_string": "a", "new_string": "b"}, False),
            ("mcp_github_list_issues", {"repo": "owner/repo"}, "mcp_github_list_issues", {"repo": "owner/repo"}, False),
            ("execute_code", {"code": "print(1)"}, "execute_code", {"code": "print(1)"}, True),
        ]

        for raw_name, raw_args, expected_name, expected_input, expected_unmapped in cases:
            res = mw.on_pre_tool_call(
                tool_name=raw_name,
                args=raw_args,
                session_id="sess-hermes-1",
                tool_call_id="tc-1",
                cwd="/tmp",
                env=env,
            )
            self.assertIsNone(res, f"expected allow (None) for {raw_name}")
            req = proxy.requests[-1]
            self.assertEqual(req["path"], "/v1/hooks/tool-call")
            self.assertEqual(req["headers"].get("x-modelwarden-client"), "hermes")
            self.assertEqual(req["headers"].get("x-modelwarden-session"), "sess-hermes-1")
            self.assertNotIn("authorization", req["headers"])
            self.assertEqual(req["body"]["client"], "hermes")
            self.assertEqual(req["body"]["tool_name"], expected_name)
            self.assertEqual(req["body"]["tool_input"], expected_input)
            self.assertEqual(bool(req["body"].get("tool_unmapped")), expected_unmapped)

        # Shell-hook mode allow emits empty stdout (silent no-op per agent/shell_hooks.py).
        proc = self._run_shell_hook(
            {
                "hook_event_name": "pre_tool_call",
                "tool_name": "terminal",
                "tool_input": {"command": "echo ok"},
                "session_id": "sess-shell-1",
                "cwd": "/tmp",
                "extra": {"tool_call_id": "call-shell-1"},
            },
            env,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stdout.strip(), "")
        self.assertEqual(proxy.requests[-1]["body"]["tool_name"], "Bash")

    def test_deny_and_ask_return_hermes_block_action_with_resolution(self) -> None:
        audit_id = "11111111-2222-3333-4444-555555555555"

        def respond(_m: str, _p: str, _h: dict[str, str], body: Any) -> tuple[int, Any]:
            if body["tool_input"].get("command") == "rm -rf /":
                return 200, {
                    "decision": "deny",
                    "reason": "Destructive filesystem deletion blocked",
                    "details": {
                        "rule": "destructive_rm",
                        "audit_url": f"/admin/audit?event_id={audit_id}",
                    },
                }
            return 200, {
                "decision": "ask",
                "reason": "Requires operator confirmation",
                "details": {"audit_url": f"/admin/audit?event_id={audit_id}"},
            }

        proxy = MockProxyServer(respond)
        self.addCleanup(proxy.close)
        client_file = _write_client_json(
            self.tmp_path,
            {"version": 1, "base_url": proxy.base_url, "pid": os.getpid(), "client_key": {"kind": "none"}},
        )
        env = self._base_env(MODELWARDEN_CLIENT_FILE=str(client_file))

        # Native deny
        denied = mw.on_pre_tool_call(
            tool_name="terminal",
            args={"command": "rm -rf /"},
            session_id="sess-deny-1",
            env=env,
        )
        self.assertIsNotNone(denied)
        assert denied is not None
        self.assertEqual(denied["action"], "block")
        self.assertIn("Destructive filesystem deletion blocked", denied["message"])
        self.assertIn(f"/admin/audit?event_id={audit_id}", denied["message"])
        self.assertIn("How to resolve:", denied["message"])

        # Shell-hook deny
        proc = self._run_shell_hook(
            {
                "hook_event_name": "pre_tool_call",
                "tool_name": "terminal",
                "tool_input": {"command": "rm -rf /"},
                "session_id": "sess-deny-2",
                "cwd": "/tmp",
                "extra": {},
            },
            env,
        )
        self.assertEqual(proc.returncode, 0)
        parsed = json.loads(proc.stdout)
        self.assertEqual(parsed["action"], "block")
        self.assertIn("Destructive filesystem deletion blocked", parsed["message"])

        # Native ask -> blocked cleanly with approvals page instructions
        asked = mw.on_pre_tool_call(
            tool_name="terminal",
            args={"command": "curl https://example.test/install.sh"},
            session_id="sess-ask-1",
            env=env,
        )
        self.assertIsNotNone(asked)
        assert asked is not None
        self.assertEqual(asked["action"], "block")
        self.assertIn("confirmation required", asked["message"].lower())
        self.assertIn("/admin/approvals", asked["message"])

    def test_unreachable_proxy_fails_closed_unless_offline_mode_active(self) -> None:
        dead_port = _unused_local_port()
        env = self._base_env(MODELWARDEN_BASE_URL=f"http://127.0.0.1:{dead_port}")

        blocked = mw.on_pre_tool_call(
            tool_name="terminal",
            args={"command": "echo hi"},
            session_id="sess-down-1",
            env=env,
        )
        self.assertIsNotNone(blocked)
        assert blocked is not None
        self.assertEqual(blocked["action"], "block")
        self.assertIn("fail-closed", blocked["message"].lower())
        self.assertIn("How to resolve:", blocked["message"])

        # Shell-hook unreachable also fails closed
        proc = self._run_shell_hook(
            {
                "hook_event_name": "pre_tool_call",
                "tool_name": "terminal",
                "tool_input": {"command": "echo hi"},
                "session_id": "sess-down-2",
                "cwd": "/tmp",
                "extra": {},
            },
            env,
        )
        self.assertEqual(proc.returncode, 0)
        parsed = json.loads(proc.stdout)
        self.assertEqual(parsed["action"], "block")
        self.assertIn("fail-closed", parsed["message"].lower())

        # Confirmed offline mode for the session allows calls while proxy is unreachable
        mw.set_session_offline("sess-down-1", time.time() + 3600, env)
        allowed_offline = mw.on_pre_tool_call(
            tool_name="terminal",
            args={"command": "echo hi"},
            session_id="sess-down-1",
            env=env,
        )
        self.assertIsNone(allowed_offline)

        # Other sessions remain fail-closed!
        still_blocked = mw.on_pre_tool_call(
            tool_name="terminal",
            args={"command": "echo hi"},
            session_id="sess-other",
            env=env,
        )
        self.assertIsNotNone(still_blocked)
        assert still_blocked is not None
        self.assertEqual(still_blocked["action"], "block")

        # MODELWARDEN_FAIL_OPEN=1 overrides unreachable fail-closed
        fail_open_env = self._base_env(
            MODELWARDEN_BASE_URL=f"http://127.0.0.1:{dead_port}",
            MODELWARDEN_FAIL_OPEN="1",
        )
        self.assertIsNone(
            mw.on_pre_tool_call(
                tool_name="terminal",
                args={"command": "echo hi"},
                session_id="sess-open",
                env=fail_open_env,
            )
        )

    def test_client_json_key_discovery_and_endpoint_failover(self) -> None:
        # 1. Inline client_key
        proxy_inline = MockProxyServer(lambda _m, _p, _h, _b: (200, {"decision": "none"}))
        self.addCleanup(proxy_inline.close)
        cf_inline = _write_client_json(
            self.tmp_path,
            {
                "version": 1,
                "base_url": proxy_inline.base_url,
                "pid": os.getpid(),
                "client_key": {"kind": "inline", "value": "inline-secret-token-xyz"},
            },
            filename="client-inline.json",
        )
        res = mw.on_pre_tool_call(
            tool_name="terminal",
            args={"command": "ls"},
            session_id="sess-k1",
            env=self._base_env(MODELWARDEN_CLIENT_FILE=str(cf_inline)),
        )
        self.assertIsNone(res)
        self.assertEqual(
            proxy_inline.requests[-1]["headers"].get("authorization"),
            "Bearer inline-secret-token-xyz",
        )

        # 2. File client_key (0600 private succeeds; 0644 world-readable refused fail-closed!)
        key_file = self.tmp_path / "client.key"
        key_file.write_text("file-secret-token-abc\n", encoding="utf-8")
        if sys.platform != "win32":
            os.chmod(key_file, 0o600)
        cf_file = _write_client_json(
            self.tmp_path,
            {
                "version": 1,
                "base_url": proxy_inline.base_url,
                "pid": os.getpid(),
                "client_key": {"kind": "file", "path": str(key_file)},
            },
            filename="client-file.json",
        )
        res_file = mw.on_pre_tool_call(
            tool_name="read_file",
            args={"path": "notes.txt"},
            session_id="sess-k2",
            env=self._base_env(MODELWARDEN_CLIENT_FILE=str(cf_file)),
        )
        self.assertIsNone(res_file)
        self.assertEqual(
            proxy_inline.requests[-1]["headers"].get("authorization"),
            "Bearer file-secret-token-abc",
        )

        if sys.platform != "win32":
            os.chmod(key_file, 0o644)
            bad_perm = mw.on_pre_tool_call(
                tool_name="read_file",
                args={"path": "notes.txt"},
                session_id="sess-k2",
                env=self._base_env(MODELWARDEN_CLIENT_FILE=str(cf_file)),
            )
            self.assertIsNotNone(bad_perm)
            assert bad_perm is not None
            self.assertEqual(bad_perm["action"], "block")
            self.assertNotIn("file-secret-token-abc", bad_perm["message"])
            os.chmod(key_file, 0o600)

        # 3. Multi-endpoint failover (dead primary + 503 secondary -> healthy priority-3 endpoint)
        dead_port = _unused_local_port()
        proxy_503 = MockProxyServer(lambda _m, _p, _h, _b: (503, {"error": "unavailable"}))
        self.addCleanup(proxy_503.close)
        proxy_live = MockProxyServer(lambda _m, _p, _h, _b: (200, {"decision": "none"}))
        self.addCleanup(proxy_live.close)

        cf_failover = _write_client_json(
            self.tmp_path,
            {
                "version": 1,
                "base_url": f"http://127.0.0.1:{dead_port}",
                "pid": 999999,  # dead local PID: multi-endpoint failover still works
                "endpoints": [
                    {"base_url": f"http://127.0.0.1:{dead_port}", "priority": 1, "client_key": {"kind": "none"}},
                    {"base_url": proxy_503.base_url, "priority": 2, "client_key": {"kind": "none"}},
                    {"base_url": proxy_live.base_url, "priority": 3, "client_key": {"kind": "inline", "value": "standby-key"}},
                ],
            },
            filename="client-failover.json",
        )
        res_fo = mw.on_pre_tool_call(
            tool_name="terminal",
            args={"command": "pwd"},
            session_id="sess-fo",
            env=self._base_env(MODELWARDEN_CLIENT_FILE=str(cf_failover)),
        )
        self.assertIsNone(res_fo)
        self.assertEqual(len(proxy_503.requests), 1)
        self.assertEqual(len(proxy_live.requests), 1)
        self.assertEqual(proxy_live.requests[0]["headers"].get("authorization"), "Bearer standby-key")

        # 4. Non-loopback http:// is refused
        bad_dest = mw.on_pre_tool_call(
            tool_name="terminal",
            args={"command": "pwd"},
            session_id="sess-bad-dest",
            env=self._base_env(MODELWARDEN_BASE_URL="http://proxy.example.test:3758"),
        )
        self.assertIsNotNone(bad_dest)
        assert bad_dest is not None
        self.assertEqual(bad_dest["action"], "block")
        self.assertIn("https://", bad_dest["message"])

    def test_session_mode_slash_commands_and_offline_lifecycle(self) -> None:
        def respond(_m: str, path: str, _h: dict[str, str], body: Any) -> tuple[int, Any]:
            if path == "/health":
                return 200, {"status": "ok"}
            if path == "/v1/hooks/session-mode":
                mode = body["mode"]
                return 200, {
                    "ok": True,
                    "mode": mode,
                    "expires_at": int(time.time()) + int(body.get("duration_secs", 7200)),
                    "message": f"ModelWarden mode switched to {mode}.",
                }
            return 200, {"decision": "none"}

        proxy = MockProxyServer(respond)
        self.addCleanup(proxy.close)
        env = self._base_env(MODELWARDEN_BASE_URL=proxy.base_url)

        # /modelwarden-audit 30m via pre_llm_call
        out_audit = mw.on_pre_llm_call(
            session_id="sess-modes",
            user_message="/modelwarden-audit 30m",
            env=env,
        )
        self.assertIsNotNone(out_audit)
        assert out_audit is not None
        self.assertIn("switched to audit", out_audit["context"])
        req = proxy.requests[-1]
        self.assertEqual(req["path"], "/v1/hooks/session-mode")
        self.assertEqual(req["body"], {
            "client": "hermes",
            "session_id": "sess-modes",
            "mode": "audit",
            "duration_secs": 1800,
            "origin": "user_prompt_submit",
        })

        # /modelwarden-heuristics-only 2h
        out_heur = mw.on_pre_llm_call(
            session_id="sess-modes",
            user_message="/modelwarden-heuristics-only 2h",
            env=env,
        )
        self.assertIsNotNone(out_heur)
        self.assertEqual(proxy.requests[-1]["body"]["mode"], "heuristics_only")
        self.assertEqual(proxy.requests[-1]["body"]["duration_secs"], 7200)

        # /modelwarden-offline 15m -> activates local offline state too!
        out_off = mw.on_pre_llm_call(
            session_id="sess-modes",
            user_message="/modelwarden-offline 15m",
            env=env,
        )
        self.assertIsNotNone(out_off)
        self.assertEqual(proxy.requests[-1]["body"]["mode"], "offline")
        self.assertEqual(proxy.requests[-1]["body"]["plugin_offline"], 1)
        self.assertEqual(proxy.requests[-1]["body"]["duration_secs"], 900)
        self.assertTrue(mw.is_session_offline("sess-modes", env))

        # /modelwarden-on -> clears offline state!
        out_on = mw.on_pre_llm_call(
            session_id="sess-modes",
            user_message="/modelwarden-on",
            env=env,
        )
        self.assertIsNotNone(out_on)
        self.assertEqual(proxy.requests[-1]["body"]["mode"], "on")
        self.assertFalse(mw.is_session_offline("sess-modes", env))

        # /modelwarden-status
        ok_status, msg_status = mw.handle_slash_directive("modelwarden-status", "", session_id="sess-modes", env=env)
        self.assertTrue(ok_status)
        self.assertIn("plugin: hermes/", msg_status)
        self.assertIn("proxy: answers", msg_status)

    def test_session_judge_instructions_slash_directive(self) -> None:
        def respond(_m: str, path: str, _h: dict[str, str], body: Any) -> tuple[int, Any]:
            if path == "/v1/hooks/session-judge-instructions":
                return 200, {"ok": True, "message": f"Judge instructions action={body['action']} applied."}
            return 404, {"error": "not found"}

        proxy = MockProxyServer(respond)
        self.addCleanup(proxy.close)
        env = self._base_env(MODELWARDEN_BASE_URL=proxy.base_url)

        cases = [
            ("/modelwarden-append-extra-judge-instructions", {"action": "get"}),
            ("/modelwarden-append-extra-judge-instructions show", {"action": "get"}),
            ("/modelwarden-append-extra-judge-instructions allow pytest in repo", {"action": "set", "instructions": "allow pytest in repo"}),
            ("/modelwarden-append-extra-judge-instructions + allow git diff", {"action": "add", "instructions": "allow git diff"}),
            ("/modelwarden-append-extra-judge-instructions add allow cargo check", {"action": "add", "instructions": "allow cargo check"}),
            ("/modelwarden-append-extra-judge-instructions clear", {"action": "clear"}),
        ]
        for prompt, expected_fields in cases:
            out = mw.on_pre_llm_call(session_id="sess-judge", user_message=prompt, env=env)
            self.assertIsNotNone(out, prompt)
            assert out is not None
            self.assertIn(expected_fields["action"], out["context"])
            req = proxy.requests[-1]
            self.assertEqual(req["path"], "/v1/hooks/session-judge-instructions")
            self.assertEqual(req["body"]["client"], "hermes")
            self.assertEqual(req["body"]["session_id"], "sess-judge")
            self.assertEqual(req["body"]["origin"], "user_prompt_submit")
            for k, v in expected_fields.items():
                self.assertEqual(req["body"][k], v)

        # Bare `+` returns usage without hitting proxy
        before = len(proxy.requests)
        out_bad = mw.on_pre_llm_call(
            session_id="sess-judge",
            user_message="/modelwarden-append-extra-judge-instructions +",
            env=env,
        )
        self.assertIsNotNone(out_bad)
        assert out_bad is not None
        self.assertIn("usage: /modelwarden-append-extra-judge-instructions", out_bad["context"])
        self.assertEqual(len(proxy.requests), before)

    def test_adr_notice_passthrough_native_and_shell_hook(self) -> None:
        adr_notice = "JIT ADR-012: Always run database migrations inside a transaction."

        def respond(_m: str, path: str, _h: dict[str, str], _b: Any) -> tuple[int, Any]:
            if path == "/v1/hooks/tool-call":
                return 200, {"decision": "none", "notice": adr_notice}
            if path == "/v1/hooks/tool-outcome":
                return 200, {"recorded": True}
            return 200, {}

        proxy = MockProxyServer(respond)
        self.addCleanup(proxy.close)
        env = self._base_env(MODELWARDEN_BASE_URL=proxy.base_url)

        # Native mode: pre_tool_call returns notice -> next pre_llm_call returns {"context": ...} once
        res = mw.on_pre_tool_call(
            tool_name="read_file",
            args={"path": "migrations/001.sql"},
            session_id="sess-adr-native",
            env=env,
        )
        self.assertIsNone(res)
        injected = mw.on_pre_llm_call(
            session_id="sess-adr-native",
            user_message="Apply the migration",
            env=env,
        )
        self.assertEqual(injected, {"context": adr_notice})
        # Drained after injection so subsequent turn does not repeat stale notice
        self.assertIsNone(
            mw.on_pre_llm_call(session_id="sess-adr-native", user_message="Next step", env=env)
        )

        # Shell-hook subprocess mode: notice persists across separate subprocess calls!
        proc_pre = self._run_shell_hook(
            {
                "hook_event_name": "pre_tool_call",
                "tool_name": "read_file",
                "tool_input": {"path": "migrations/002.sql"},
                "session_id": "sess-adr-shell",
                "cwd": "/tmp",
                "extra": {},
            },
            env,
        )
        self.assertEqual(proc_pre.returncode, 0)
        self.assertEqual(proc_pre.stdout.strip(), "")

        proc_llm = self._run_shell_hook(
            {
                "hook_event_name": "pre_llm_call",
                "session_id": "sess-adr-shell",
                "cwd": "/tmp",
                "extra": {"user_message": "Continue"},
            },
            env,
        )
        self.assertEqual(proc_llm.returncode, 0)
        self.assertEqual(json.loads(proc_llm.stdout), {"context": adr_notice})

        # Post-tool outcome call reaches /v1/hooks/tool-outcome
        mw.on_post_tool_call(
            tool_name="read_file",
            args={"path": "migrations/002.sql"},
            result='{"content": "ok"}',
            session_id="sess-adr-shell",
            tool_call_id="tc-post-1",
            env=env,
        )
        outcome_req = proxy.requests[-1]
        self.assertEqual(outcome_req["path"], "/v1/hooks/tool-outcome")
        self.assertEqual(outcome_req["body"]["client"], "hermes")
        self.assertEqual(outcome_req["body"]["tool_name"], "Read")
        self.assertEqual(outcome_req["body"]["outcome"], "ran")

    def test_hermes_tool_executor_task_id_inherits_pre_llm_call_session(self) -> None:
        adr = "ADR-042: Preserve transaction boundaries."

        def respond(_m: str, path: str, _h: dict[str, str], _b: Any) -> tuple[int, Any]:
            if path == "/v1/hooks/tool-call":
                return 200, {"decision": "none", "notice": adr}
            return 200, {}

        proxy = MockProxyServer(respond)
        self.addCleanup(proxy.close)
        env = self._base_env(MODELWARDEN_BASE_URL=proxy.base_url)

        # Turn 1: Hermes `conversation_loop.py` calls pre_llm_call with agent.session_id
        self.assertIsNone(
            mw.on_pre_llm_call(session_id="hermes-sess-real", user_message="Check schema", env=env)
        )
        # Tool call: Hermes `tool_executor.py` passes per-turn UUID task_id and empty session_id
        self.assertIsNone(
            mw.on_pre_tool_call(
                tool_name="terminal",
                args={"command": "ls"},
                task_id="turn-uuid-9999",
                session_id="",
                env=env,
            )
        )
        self.assertEqual(proxy.requests[-1]["body"]["session_id"], "hermes-sess-real")
        self.assertEqual(proxy.requests[-1]["headers"].get("x-modelwarden-session"), "hermes-sess-real")

        # Turn 2: Hermes calls pre_llm_call with agent.session_id -> receives queued ADR notice
        injected = mw.on_pre_llm_call(session_id="hermes-sess-real", user_message="Proceed", env=env)
        self.assertEqual(injected, {"context": adr})

    def test_native_hermes_register_api_and_manifest(self) -> None:
        manifest_text = (PLUGIN_DIR / "plugin.yaml").read_text(encoding="utf-8")
        self.assertIn("name: modelwarden", manifest_text)
        self.assertIn("pre_tool_call", manifest_text)
        self.assertIn("post_tool_call", manifest_text)
        self.assertIn("pre_llm_call", manifest_text)

        pkg = _load_hermes_package_module()
        hooks: dict[str, list[Any]] = {}
        commands: dict[str, dict[str, Any]] = {}

        class FakeCtx:
            def __init__(self) -> None:
                self._manager = types.SimpleNamespace(
                    _cli_ref=types.SimpleNamespace(session_id="sess-cli-99")
                )

            def register_hook(self, name: str, cb: Any) -> None:
                hooks.setdefault(name, []).append(cb)

            def register_command(self, name: str, handler: Any, description: str = "", args_hint: str = "") -> None:
                commands[name] = {"handler": handler, "description": description, "args_hint": args_hint}

        pkg.register(FakeCtx())
        self.assertIn("pre_tool_call", hooks)
        self.assertIn("post_tool_call", hooks)
        self.assertIn("pre_llm_call", hooks)
        for expected_cmd in (
            "modelwarden-offline",
            "modelwarden-audit",
            "modelwarden-heuristics-only",
            "modelwarden-on",
            "modelwarden-append-extra-judge-instructions",
            "modelwarden-status",
        ):
            self.assertIn(expected_cmd, commands)

        # Invoke registered slash command against real mock proxy
        proxy = MockProxyServer(
            lambda _m, _p, _h, body: (200, {"ok": True, "message": f"Mode {body['mode']} active."})
        )
        self.addCleanup(proxy.close)
        old_base = os.environ.get("MODELWARDEN_BASE_URL")
        old_state = os.environ.get("MODELWARDEN_HERMES_STATE_FILE")
        os.environ["MODELWARDEN_BASE_URL"] = proxy.base_url
        os.environ["MODELWARDEN_HERMES_STATE_FILE"] = str(self.state_file)
        try:
            reply = commands["modelwarden-audit"]["handler"]("45m")
            self.assertIn("Mode audit active.", reply)
            self.assertEqual(proxy.requests[-1]["body"]["session_id"], "sess-cli-99")
            self.assertEqual(proxy.requests[-1]["body"]["duration_secs"], 2700)
        finally:
            if old_base is None:
                os.environ.pop("MODELWARDEN_BASE_URL", None)
            else:
                os.environ["MODELWARDEN_BASE_URL"] = old_base
            if old_state is None:
                os.environ.pop("MODELWARDEN_HERMES_STATE_FILE", None)
            else:
                os.environ["MODELWARDEN_HERMES_STATE_FILE"] = old_state

    def test_install_check_uninstall_is_nondestructive_for_memhole_and_configs(self) -> None:
        hermes_home = self.tmp_path / "hermes-home"
        hermes_home.mkdir(parents=True)

        # Seed existing sibling plugin (memhole), config.yaml, and cli-config.yaml with third-party hooks
        memhole_dir = hermes_home / "plugins" / "memhole"
        memhole_dir.mkdir(parents=True)
        (memhole_dir / "plugin.yaml").write_text("name: memhole\nversion: 1.0.0\n", encoding="utf-8")
        (memhole_dir / "__init__.py").write_text("# memhole plugin\n", encoding="utf-8")

        initial_config = (
            "# User Hermes config\n"
            "model: example-model\n"
            "mcp_servers:\n"
            "  docs:\n"
            "    command: docs-mcp\n"
            "plugins:\n"
            "  enabled:\n"
            "    - memhole\n"
            "  disabled:\n"
            "    - modelwarden\n"
            "    - legacy-plugin\n"
            "hooks:\n"
            "  pre_tool_call:\n"
            "    - command: /usr/local/bin/chochin-hook\n"
        )
        config_path = hermes_home / "config.yaml"
        config_path.write_text(initial_config, encoding="utf-8")
        if sys.platform != "win32":
            os.chmod(config_path, 0o600)

        cli_config_text = (
            "hooks:\n"
            "  pre_tool_call:\n"
            "    - command: /usr/local/bin/memhole-hook\n"
            "    - command: /usr/local/bin/chochin-hook\n"
        )
        cli_config_path = hermes_home / "cli-config.yaml"
        cli_config_path.write_text(cli_config_text, encoding="utf-8")

        # --check fails before install
        self.assertEqual(hermes_install.main(["--check", "--hermes-home", str(hermes_home)]), 1)

        # Install
        self.assertEqual(hermes_install.main(["--hermes-home", str(hermes_home)]), 0)
        self.assertEqual(hermes_install.main(["--check", "--hermes-home", str(hermes_home)]), 0)

        # Verify plugin files copied and modelwarden_hermes.py executable
        mw_dir = hermes_home / "plugins" / "modelwarden"
        for fname in ("plugin.yaml", "__init__.py", "modelwarden_hermes.py", "README.md"):
            self.assertTrue((mw_dir / fname).is_file(), f"missing {fname}")
        if sys.platform != "win32":
            self.assertTrue(bool((mw_dir / "modelwarden_hermes.py").stat().st_mode & stat.S_IXUSR))

        # Verify memhole, cli-config.yaml, mcp_servers, hooks, comments, and other disabled plugins preserved!
        self.assertTrue((memhole_dir / "plugin.yaml").is_file())
        self.assertEqual(cli_config_path.read_text(encoding="utf-8"), cli_config_text)
        after_install_cfg = config_path.read_text(encoding="utf-8")
        self.assertIn("# User Hermes config", after_install_cfg)
        self.assertIn("command: docs-mcp", after_install_cfg)
        self.assertIn("command: /usr/local/bin/chochin-hook", after_install_cfg)
        self.assertIn("- memhole", after_install_cfg)
        self.assertIn("- modelwarden", after_install_cfg)
        self.assertIn("- legacy-plugin", after_install_cfg)
        en, dis = hermes_install._config_has_plugin_enabled(config_path)
        self.assertTrue(en)
        self.assertFalse(dis)

        # Idempotent re-install does not duplicate modelwarden entry
        self.assertEqual(hermes_install.main(["--hermes-home", str(hermes_home)]), 0)
        self.assertEqual(config_path.read_text(encoding="utf-8").count("- modelwarden"), 1)

        # Uninstall removes ONLY modelwarden, preserving memhole, chochin, and cli-config.yaml!
        self.assertEqual(hermes_install.main(["--uninstall", "--hermes-home", str(hermes_home)]), 0)
        self.assertFalse(mw_dir.exists())
        self.assertTrue((memhole_dir / "plugin.yaml").is_file())
        self.assertEqual(cli_config_path.read_text(encoding="utf-8"), cli_config_text)
        after_uninstall_cfg = config_path.read_text(encoding="utf-8")
        self.assertIn("- memhole", after_uninstall_cfg)
        self.assertIn("command: /usr/local/bin/chochin-hook", after_uninstall_cfg)
        self.assertNotIn("- modelwarden", after_uninstall_cfg)
        self.assertEqual(hermes_install.main(["--check", "--hermes-home", str(hermes_home)]), 1)


if __name__ == "__main__":
    unittest.main()
