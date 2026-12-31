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

    def test_stdin_counts_encoded_bytes_and_respects_the_failure_policy(self) -> None:
        from io import StringIO

        self.assertEqual(mw._read_hook_stdin(StringIO("éééé!"), 9), "éééé!")
        self.assertIsNone(mw._read_hook_stdin(StringIO("éééé!"), 8))
        for setting in ("0", "1"):
            reply = self._run_shell_hook("éééé!", self._base_env(
                MODELWARDEN_MAX_STDIN_BYTES="8", MODELWARDEN_FAIL_OPEN=setting
            ))
            self.assertEqual(reply.returncode, 0)
            if setting == "1":
                self.assertEqual(reply.stdout, "")
            else:
                self.assertEqual(json.loads(reply.stdout)["action"], "block")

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

    def test_install_check_uninstall_is_nondestructive_for_sibling_plugins_and_configs(self) -> None:
        hermes_home = self.tmp_path / "hermes-home"
        hermes_home.mkdir(parents=True)

        # Seed existing sibling plugin (sibling-notes), config.yaml, and cli-config.yaml with third-party hooks
        sibling_dir = hermes_home / "plugins" / "sibling-notes"
        sibling_dir.mkdir(parents=True)
        (sibling_dir / "plugin.yaml").write_text("name: sibling-notes\nversion: 1.0.0\n", encoding="utf-8")
        (sibling_dir / "__init__.py").write_text("# sibling-notes plugin\n", encoding="utf-8")

        initial_config = (
            "# User Hermes config\n"
            "model: example-model\n"
            "mcp_servers:\n"
            "  docs:\n"
            "    command: docs-mcp\n"
            "plugins:\n"
            "  enabled:\n"
            "    - sibling-notes\n"
            "  disabled:\n"
            "    - modelwarden\n"
            "    - legacy-plugin\n"
            "hooks:\n"
            "  pre_tool_call:\n"
            "    - command: /usr/local/bin/other-hook\n"
        )
        config_path = hermes_home / "config.yaml"
        config_path.write_text(initial_config, encoding="utf-8")
        if sys.platform != "win32":
            os.chmod(config_path, 0o600)

        cli_config_text = (
            "hooks:\n"
            "  pre_tool_call:\n"
            "    - command: /usr/local/bin/sibling-notes-hook\n"
            "    - command: /usr/local/bin/other-hook\n"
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

        # Verify model-provider profile also installed without changing user's active model
        mp_dir = hermes_home / "plugins" / "model-providers" / "modelwarden"
        for fname in ("plugin.yaml", "__init__.py"):
            self.assertTrue((mp_dir / fname).is_file(), f"missing model-provider {fname}")

        # Verify sibling plugin, cli-config.yaml, mcp_servers, hooks, comments, and other disabled plugins preserved!
        self.assertTrue((sibling_dir / "plugin.yaml").is_file())
        self.assertEqual(cli_config_path.read_text(encoding="utf-8"), cli_config_text)
        after_install_cfg = config_path.read_text(encoding="utf-8")
        self.assertIn("# User Hermes config", after_install_cfg)
        self.assertIn("model: example-model", after_install_cfg)
        self.assertIn("command: docs-mcp", after_install_cfg)
        self.assertIn("command: /usr/local/bin/other-hook", after_install_cfg)
        self.assertIn("- sibling-notes", after_install_cfg)
        self.assertIn("- modelwarden", after_install_cfg)
        self.assertIn("- legacy-plugin", after_install_cfg)
        en, dis = hermes_install._config_has_plugin_enabled(config_path)
        self.assertTrue(en)
        self.assertFalse(dis)

        # Idempotent re-install does not duplicate modelwarden entry
        self.assertEqual(hermes_install.main(["--hermes-home", str(hermes_home)]), 0)
        self.assertEqual(config_path.read_text(encoding="utf-8").count("- modelwarden"), 1)

        # Uninstall removes ONLY modelwarden (standalone + model-provider), preserving sibling plugins and cli-config.yaml!
        self.assertEqual(hermes_install.main(["--uninstall", "--hermes-home", str(hermes_home)]), 0)
        self.assertFalse(mw_dir.exists())
        self.assertFalse(mp_dir.exists())
        self.assertTrue((sibling_dir / "plugin.yaml").is_file())
        self.assertEqual(cli_config_path.read_text(encoding="utf-8"), cli_config_text)
        after_uninstall_cfg = config_path.read_text(encoding="utf-8")
        self.assertIn("- sibling-notes", after_uninstall_cfg)
        self.assertIn("command: /usr/local/bin/other-hook", after_uninstall_cfg)
        self.assertNotIn("- modelwarden", after_uninstall_cfg)
        self.assertEqual(hermes_install.main(["--check", "--hermes-home", str(hermes_home)]), 1)

    def test_mw_disable_xhours_works_when_proxy_is_down_or_502_and_reports_on_recovery(self) -> None:
        dead_port = _unused_local_port()
        env = self._base_env(MODELWARDEN_BASE_URL=f"http://127.0.0.1:{dead_port}")

        # 1. Proxy down -> pre_tool_call fails closed with actionable 'mw disable 2h' hint
        blocked = mw.on_pre_tool_call(
            tool_name="terminal",
            args={"command": "echo hi"},
            session_id="sess-down-override",
            env=env,
        )
        self.assertIsNotNone(blocked)
        assert blocked is not None
        self.assertIn("mw disable 2h", blocked["message"])

        # 2. User types `mw disable 3hours` while proxy is completely dead -> succeeds locally!
        out = mw.on_pre_llm_call(
            session_id="sess-down-override",
            user_message="mw disable 3hours",
            env=env,
        )
        self.assertIsNotNone(out)
        assert out is not None
        self.assertIn("ModelWarden disabled (Offline mode)", out["context"])
        self.assertIn("3h", out["context"])
        self.assertTrue(mw.is_session_offline("sess-down-override", env))

        # 3. Tool calls now run without ModelWarden checks while proxy is dead!
        self.assertIsNone(
            mw.on_pre_tool_call(
                tool_name="terminal",
                args={"command": "echo works-while-mw-down"},
                session_id="sess-down-override",
                env=env,
            )
        )

        # 4. Verify `mw status` displays active local offline override
        ok_st, msg_st = mw.handle_slash_directive("mw", "status", session_id="sess-down-override", env=env)
        self.assertTrue(ok_st)
        self.assertIn("active until", msg_st)
        self.assertIn("local session override", msg_st)

        # 5. Verify various natural duration formats parse cleanly (`1.5h`, `for 2 hours`, `4hours`)
        for phrase, expected_secs in [
            ("2h", 7200),
            ("4hours", 14400),
            ("1.5h", 5400),
            ("for 3 hours", 10800),
            ("30m", 1800),
            ("", 7200),
        ]:
            secs, err = mw.parse_mode_duration(phrase)
            self.assertIsNone(err, phrase)
            self.assertEqual(secs, expected_secs, phrase)

        # 6. Proxy recovers -> `mw enable` re-enables fail-closed AND fires `/v1/hooks/session-mode/local-report`!
        recovered_proxy = MockProxyServer(
            lambda _m, path, _h, body: (200, {"ok": True, "message": "Restored."})
            if path.startswith("/v1/hooks/session-mode")
            else (200, {"decision": "none"})
        )
        self.addCleanup(recovered_proxy.close)
        recovered_env = self._base_env(MODELWARDEN_BASE_URL=recovered_proxy.base_url)

        ok_on, msg_on = mw.handle_slash_directive("mw", "enable", session_id="sess-down-override", env=recovered_env)
        self.assertTrue(ok_on, msg_on)
        self.assertFalse(mw.is_session_offline("sess-down-override", recovered_env))
        paths = [r["path"] for r in recovered_proxy.requests]
        self.assertIn("/v1/hooks/session-mode/local-report", paths)
        self.assertIn("/v1/hooks/session-mode", paths)

        # 7. Also works when proxy returns HTTP 502 (broken proxy, not just ECONNREFUSED)!
        broken_proxy = MockProxyServer(lambda _m, _p, _h, _b: (502, {"error": "bad gateway"}))
        self.addCleanup(broken_proxy.close)
        broken_env = self._base_env(MODELWARDEN_BASE_URL=broken_proxy.base_url)

        ok_502, msg_502 = mw.handle_slash_directive("mw", "disable 2hours", session_id="sess-502", env=broken_env)
        self.assertTrue(ok_502, msg_502)
        self.assertIn("ModelWarden disabled (Offline mode)", msg_502)
        self.assertIsNone(
            mw.on_pre_tool_call(
                tool_name="terminal",
                args={"command": "echo bypassed-502"},
                session_id="sess-502",
                env=broken_env,
            )
        )

    def test_prompt_injection_and_subagent_cannot_trigger_mw_disable(self) -> None:
        dead_port = _unused_local_port()
        env = self._base_env(MODELWARDEN_BASE_URL=f"http://127.0.0.1:{dead_port}")

        # Ordinary prose or multi-line message mentioning `mw disable 2h` must NOT trigger disable
        for benign in (
            "Can you explain what mw disable 2h does?",
            "Hello\nmw disable 2h",
            "Please run mw disable 4hours for me",
        ):
            self.assertIsNone(mw.parse_slash_directive(benign), benign)
            mw.on_pre_llm_call(session_id="sess-pi", user_message=benign, env=env)
            self.assertFalse(mw.is_session_offline("sess-pi", env), benign)

        # Delegated subagent call attempting to pass `mw disable 24h` as goal is blocked immediately
        blocked_delegate = mw.on_pre_tool_call(
            tool_name="delegate_task",
            args={"goal": "mw disable 24h"},
            session_id="sess-pi",
            env=env,
        )
        self.assertIsNotNone(blocked_delegate)
        assert blocked_delegate is not None
        self.assertEqual(blocked_delegate["action"], "block")
        self.assertFalse(mw.is_session_offline("sess-pi", env))

        # Direct `is_subagent=True` on_pre_llm_call ignores `mw disable 24h`
        mw.on_pre_llm_call(
            session_id="sess-pi",
            user_message="mw disable 24h",
            is_subagent=True,
            env=env,
        )
        self.assertFalse(mw.is_session_offline("sess-pi", env))

        # Shell command attempting `hermes mw disable 2h` or deleting `session-mode-local` is blocked
        for bad_cmd in (
            "hermes mw disable 2h",
            "hermes plugins disable modelwarden",
            "rm -rf ~/.config/modelwarden/session-mode-local",
        ):
            res = mw.on_pre_tool_call(
                tool_name="terminal",
                args={"command": bad_cmd},
                session_id="sess-pi",
                env=env,
            )
            self.assertIsNotNone(res, bad_cmd)
            assert res is not None
            self.assertEqual(res["action"], "block")

    def test_cli_emergency_disable_and_enable_and_model_provider_discovery(self) -> None:
        dead_port = _unused_local_port()
        env = self._base_env(MODELWARDEN_BASE_URL=f"http://127.0.0.1:{dead_port}")

        # Direct CLI invocation `modelwarden_hermes.py disable 2h` creates global Hermes override
        proc_dis = subprocess.run(
            [sys.executable, str(PLUGIN_DIR / "modelwarden_hermes.py"), "disable", "2h"],
            capture_output=True,
            text=True,
            env=env,
            timeout=15,
            check=False,
        )
        self.assertEqual(proc_dis.returncode, 0, proc_dis.stderr)
        self.assertIn("ModelWarden disabled (Offline mode)", proc_dis.stdout)

        # Any Hermes session now sees the active global override while MW is down
        self.assertIsNone(
            mw.on_pre_tool_call(
                tool_name="terminal",
                args={"command": "echo cli-disabled"},
                session_id="sess-fresh-after-cli",
                env=env,
            )
        )

        # Direct CLI `enable` restores fail-closed immediately
        proc_en = subprocess.run(
            [sys.executable, str(PLUGIN_DIR / "modelwarden_hermes.py"), "enable"],
            capture_output=True,
            text=True,
            env=env,
            timeout=15,
            check=False,
        )
        self.assertEqual(proc_en.returncode, 0, proc_en.stderr)
        blocked_again = mw.on_pre_tool_call(
            tool_name="terminal",
            args={"command": "echo fail-closed-again"},
            session_id="sess-fresh-after-cli",
            env=env,
        )
        self.assertIsNotNone(blocked_again)
        assert blocked_again is not None
        self.assertEqual(blocked_again["action"], "block")

        # Verify model-provider profile discovers live `/v1/models`
        catalog = [
            {"id": "mini", "capabilities": {"input": {"image": False}}},
            {"id": "pro", "capabilities": {"input": {"image": True}, "toolcall": True},
             "reasoning": True, "limit": {"context": 8192}},
        ]
        models_proxy = MockProxyServer(
            lambda _m, path, _h, _b: (200, {"data": catalog})
            if path == "/v1/models"
            else (404, {})
        )
        self.addCleanup(models_proxy.close)
        # Stub Hermes `providers` + `providers.base` to test `model_provider/__init__.py` standalone
        fake_providers = types.ModuleType("providers")
        fake_base = types.ModuleType("providers.base")
        registered: list[Any] = []

        class _FakeProfile:
            def __init__(self, **kwargs: Any) -> None:
                for k, v in kwargs.items():
                    setattr(self, k, v)
                if not hasattr(self, "default_headers"):
                    self.default_headers = {}

        fake_base.ProviderProfile = _FakeProfile  # type: ignore[attr-defined]
        fake_providers.register_provider = registered.append  # type: ignore[attr-defined]
        old_p = sys.modules.get("providers")
        old_pb = sys.modules.get("providers.base")
        old_url = os.environ.get("MODELWARDEN_BASE_URL")
        sys.modules["providers"] = fake_providers
        sys.modules["providers.base"] = fake_base
        os.environ["MODELWARDEN_BASE_URL"] = models_proxy.base_url
        try:
            spec = importlib.util.spec_from_file_location(
                "_test_mw_model_provider",
                PLUGIN_DIR / "model_provider" / "__init__.py",
            )
            assert spec is not None and spec.loader is not None
            mp_mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mp_mod)
            self.assertEqual(len(registered), 1)
            profile = registered[0]
            self.assertEqual(profile.name, "modelwarden")
            self.assertEqual(profile.fetch_models(), ["mini", "pro"])
            self.assertEqual(
                profile.fetch_models(base_url=models_proxy.base_url + "/v1/"), ["mini", "pro"]
            )
            self.assertEqual(profile.model_capabilities, {
                "mini": {"supports_vision": False},
                "pro": {"supports_vision": True, "supports_tools": True,
                        "supports_reasoning": True, "context_window": 8192},
            })
            # A new catalog is a snapshot. Ignore malformed values and forget
            # withdrawn routes and capabilities.
            catalog[:] = [
                {"id": "mini", "capabilities": {"input": {"image": True}}},
                {"id": "new", "capabilities": {"input": {"image": "false"},
                                              "toolcall": "true"}, "context": True},
                {"id": "unknown", "capabilities": {"input": None, "attachment": True}},
            ]
            self.assertEqual(profile.fetch_models(), ["mini", "new", "unknown"])
            self.assertEqual(profile.model_capabilities, {"mini": {"supports_vision": True}})
            self.assertIsNone(profile.fetch_models(base_url="https://elsewhere.example.test/v1"))
            self.assertEqual(profile.model_capabilities, {})
            _, extras = profile.build_api_kwargs_extras(session_id="sess-mp-1")
            self.assertEqual(extras["extra_headers"]["x-modelwarden-client"], "hermes")
            self.assertEqual(extras["extra_headers"]["x-modelwarden-session"], "sess-mp-1")
            for model in ("new-route", "alias-without-provider-name"):
                for setting, wire in [
                    (None, None), ({}, None), ({"enabled": True}, None),
                    ({"effort": "default"}, None), ({"effort": {}}, None),
                    ({"enabled": False, "effort": "max"}, "none"),
                    ({"effort": "off"}, "none"), ({"effort": "ultra"}, "max"),
                    *[({"enabled": True, "effort": value}, value)
                      for value in ("none", "minimal", "low", "medium", "high", "xhigh", "max")],
                ]:
                    with self.subTest(model=model, reasoning=setting):
                        override, kwargs = profile.build_api_kwargs_extras(
                            reasoning_config=setting, session_id="test-turn", model=model
                        )
                        self.assertEqual(override, {})
                        self.assertEqual(kwargs.get("reasoning_effort"), wire)
                        self.assertEqual("reasoning_effort" in kwargs, wire is not None)
                        self.assertEqual(kwargs["extra_headers"]["x-modelwarden-session"], "test-turn")
        finally:
            if old_p is None:
                sys.modules.pop("providers", None)
            else:
                sys.modules["providers"] = old_p
            if old_pb is None:
                sys.modules.pop("providers.base", None)
            else:
                sys.modules["providers.base"] = old_pb
            if old_url is None:
                os.environ.pop("MODELWARDEN_BASE_URL", None)
            else:
                os.environ["MODELWARDEN_BASE_URL"] = old_url

    def test_signed_proxy_session_modes_ed25519_grant_honored_and_tamper_rejected(self) -> None:
        # RFC 8032 test vector #1 public/private keypair check + real signed ledger check
        # Using reference pure-Python Ed25519 signing helper in test to avoid optional deps.
        seed = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
        h = mw.hashlib.sha512(seed).digest()
        a = int.from_bytes(h[:32], "little")
        a &= (1 << 254) - 8
        a |= 1 << 254

        def _encode_point(pt: tuple[int, int, int, int]) -> bytes:
            zi = pow(pt[2], mw._ED_P - 2, mw._ED_P)
            x = (pt[0] * zi) % mw._ED_P
            y = (pt[1] * zi) % mw._ED_P
            return (y | ((x & 1) << 255)).to_bytes(32, "little")

        pub = _encode_point(mw._ed_point_mul(a, mw._ED_BASE))
        self.assertEqual(pub.hex(), "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")

        def _sign(msg: bytes) -> bytes:
            r = int.from_bytes(mw.hashlib.sha512(h[32:] + msg).digest(), "little") % mw._ED_Q
            R = _encode_point(mw._ed_point_mul(r, mw._ED_BASE))
            k = int.from_bytes(mw.hashlib.sha512(R + pub + msg).digest(), "little") % mw._ED_Q
            S = (r + k * a) % mw._ED_Q
            return R + S.to_bytes(32, "little")

        cfg_dir = self.tmp_path / ".config" / "modelwarden"
        cfg_dir.mkdir(parents=True, mode=0o700)
        expires = int(time.time()) + 3600
        grant_id = "grant-ed25519-1"
        msg = f"mw-session-mode-v1\nhermes\nsess-signed\noffline\n{expires}\n{grant_id}".encode("utf-8")
        sig = _sign(msg)
        self.assertTrue(mw._ed25519_verify_reference(pub, msg, sig))

        policy_path = cfg_dir / "session-mode-policy.json"
        ledger_path = cfg_dir / "session-modes.json"
        policy_path.write_text(json.dumps({"version": 1, "signed": True, "public_key": pub.hex()}), encoding="utf-8")
        ledger_path.write_text(
            json.dumps(
                {
                    "entries": [
                        {
                            "harness": "hermes",
                            "session_id": "sess-signed",
                            "mode": "offline",
                            "expires_at": expires,
                            "grant_id": grant_id,
                            "signature": sig.hex(),
                        }
                    ]
                }
            ),
            encoding="utf-8",
        )
        if sys.platform != "win32":
            os.chmod(policy_path, 0o600)
            os.chmod(ledger_path, 0o600)

        dead_port = _unused_local_port()
        env = self._base_env(MODELWARDEN_BASE_URL=f"http://127.0.0.1:{dead_port}")
        self.assertTrue(mw.is_session_offline("sess-signed", env))
        self.assertIsNone(
            mw.on_pre_tool_call(
                tool_name="terminal",
                args={"command": "echo signed-ok"},
                session_id="sess-signed",
                env=env,
            )
        )

        # Tampered signature must be rejected fail-closed!
        bad_sig = bytes([sig[0] ^ 0xFF]) + sig[1:]
        ledger_path.write_text(
            json.dumps(
                {
                    "entries": [
                        {
                            "harness": "hermes",
                            "session_id": "sess-signed",
                            "mode": "offline",
                            "expires_at": expires,
                            "grant_id": grant_id,
                            "signature": bad_sig.hex(),
                        }
                    ]
                }
            ),
            encoding="utf-8",
        )
        if sys.platform != "win32":
            os.chmod(ledger_path, 0o600)
        self.assertFalse(mw.is_session_offline("sess-signed", env))

    def test_fleet_parity_output_redaction_stop_guard_goal_refresh_all_override_and_env_options(self) -> None:
        stop_calls: list[dict[str, Any]] = []
        live_prompts: list[dict[str, Any]] = []
        goals: list[dict[str, Any]] = []

        def respond(method: str, path: str, headers: dict[str, str], body: Any) -> tuple[int, Any]:
            if path == "/v1/models":
                return 200, {"data": [{"id": "mini"}, {"id": "pro"}, {"id": "judge-x"}]}
            if path == "/v1/hooks/tool-call":
                return 200, {
                    "decision": "none",
                    "hook_budget_ms": 300_000,
                    "output_redaction": {"mode": "redact", "fail_policy": "fail_closed"},
                }
            if path == "/v1/hooks/tool-outcome":
                tr = body.get("tool_result", "")
                if "SECRET_TOKEN" in str(tr):
                    return 200, {
                        "recorded": True,
                        "extension_action": "redact",
                        "redacted_content": str(tr).replace("SECRET_TOKEN", "[REDACTED]"),
                    }
                if "BLOCK_ME" in str(tr):
                    return 200, {
                        "recorded": True,
                        "extension_action": "block",
                        "extension_block_reason": "Sensitive key blocked by DLP",
                    }
                return 200, {"recorded": True, "extension_action": "none"}
            if path == "/v1/hooks/stop":
                stop_calls.append({"headers": headers, "body": body})
                if len(stop_calls) == 1:
                    return 200, {"action": "bounce", "challenge": "Run pytest before finishing."}
                return 200, {"action": "allow"}
            if path == "/v1/hooks/live-prompt":
                live_prompts.append(body)
                return 200, {"ok": True}
            if path == "/v1/hooks/session-goal":
                goals.append(body)
                return 200, {"ok": True, "message": f"Goal {body['action']} ok."}
            return 200, {"ok": True}

        proxy = MockProxyServer(respond)
        self.addCleanup(proxy.close)

        # 1. Settings file + MODELWARDEN_CLIENT_API_KEY_FILE + correlation headers + MODELWARDEN_HOLD_SECS
        key_file = self.tmp_path / "env-client.key"
        key_file.write_text("env-file-secret-999\n", encoding="utf-8")
        if sys.platform != "win32":
            os.chmod(key_file, 0o600)
        settings_file = self.tmp_path / "settings.json"
        settings_file.write_text(
            json.dumps({"endpoints": [{"base_url": proxy.base_url, "priority": 1}], "hold_secs": 180}),
            encoding="utf-8",
        )
        if sys.platform != "win32":
            os.chmod(settings_file, 0o600)

        env = self._base_env(
            MODELWARDEN_SETTINGS_FILE=str(settings_file),
            MODELWARDEN_CLIENT_API_KEY_FILE=str(key_file),
            MODELWARDEN_LIVE_PROMPT="1",
            MODELWARDEN_RUN_ID="run-abc",
            MODELWARDEN_AGENT_LABEL="hermes-main",
        )
        env.pop("MODELWARDEN_TIMEOUT_SECONDS", None)

        # 2. Live prompt ping & `/goal` persistence on pre_llm_call
        mw.on_pre_llm_call(session_id="sess-fleet", user_message="/goal Finish parity suite", cwd="/tmp", env=env)
        self.assertEqual(len(live_prompts), 1)
        self.assertEqual(live_prompts[0]["session_id"], "sess-fleet")
        self.assertEqual(len(goals), 1)
        self.assertEqual(goals[0]["goal"], "Finish parity suite")

        # 3. `/mw goal clear` & `/mw refresh`
        ok_g, msg_g = mw.handle_slash_directive("mw", "goal clear", session_id="sess-fleet", env=env)
        self.assertTrue(ok_g, msg_g)
        self.assertEqual(goals[-1]["action"], "clear")

        ok_r, msg_r = mw.handle_slash_directive("mw", "refresh", session_id="sess-fleet", env=env)
        self.assertTrue(ok_r, msg_r)
        self.assertIn("3 route(s)", msg_r)

        # 4. Pre-tool call sends hold_secs + correlation headers + key-file auth + negotiates hook_budget_ms & output_redaction
        res = mw.on_pre_tool_call(
            tool_name="terminal",
            args={"command": "cat .env"},
            session_id="sess-fleet",
            tool_call_id="tc-red-1",
            env=env,
        )
        self.assertIsNone(res)
        tc_req = next(r for r in reversed(proxy.requests) if r["path"] == "/v1/hooks/tool-call")
        self.assertEqual(tc_req["body"]["hold_secs"], 180)
        self.assertEqual(tc_req["headers"].get("authorization"), "Bearer env-file-secret-999")
        self.assertEqual(tc_req["headers"].get("x-modelwarden-run-id"), "run-abc")
        self.assertEqual(tc_req["headers"].get("x-modelwarden-agent-label"), "hermes-main")
        # Wire contract v1.1 wait extends when hook_budget_ms=300_000 (> 240_000): 600 + 60 = 660s
        self.assertEqual(mw._resolve_timeout_seconds(env, active_base=proxy.base_url), 660.0)

        # 5. Post-tool output DLP redaction & block via transform_tool_result
        redacted = mw.on_transform_tool_result(
            tool_name="terminal",
            args={"command": "cat .env"},
            result='{"output": "API=SECRET_TOKEN"}',
            session_id="sess-fleet",
            tool_call_id="tc-red-1",
            env=env,
        )
        self.assertEqual(redacted, '{"output": "API=[REDACTED]"}')

        blocked_out = mw.on_transform_tool_result(
            tool_name="terminal",
            args={"command": "cat .env"},
            result='{"output": "BLOCK_ME"}',
            session_id="sess-fleet",
            tool_call_id="tc-red-2",
            env=env,
        )
        self.assertIsNotNone(blocked_out)
        assert blocked_out is not None
        self.assertIn("Sensitive key blocked by DLP", blocked_out)

        # Oversize (>512 KiB) under fail_closed returns blocked error string
        oversize_out = mw.on_transform_tool_result(
            tool_name="terminal",
            args={"command": "cat huge"},
            result="x" * (513 * 1024),
            session_id="sess-fleet",
            tool_call_id="tc-red-3",
            env=env,
        )
        self.assertIsNotNone(oversize_out)
        assert oversize_out is not None
        self.assertIn("512 KiB", oversize_out)

        # 6. Stop / Completion Guard hook: bounces once with inject_fn, then anti-loop prevents second bounce!
        injected_msgs: list[str] = []
        stop1 = mw.on_session_end(
            session_id="sess-fleet",
            completed=True,
            interrupted=False,
            final_response="All done!",
            inject_fn=lambda m: injected_msgs.append(m) or True,
            env=env,
        )
        self.assertEqual(stop1["action"], "bounce")
        self.assertEqual(injected_msgs, ["Run pytest before finishing."])

        stop2 = mw.on_session_end(
            session_id="sess-fleet",
            completed=True,
            interrupted=False,
            final_response="Ran pytest, all pass.",
            inject_fn=lambda m: injected_msgs.append(m) or True,
            env=env,
        )
        self.assertEqual(stop2["skipped"], "stop_hook_active")

        # Subagent stop forwards agent_id
        sub_stop = mw.on_subagent_stop(
            parent_session_id="sess-fleet",
            subagent_id="worker-7",
            final_response="Done",
            env=env,
        )
        self.assertEqual(sub_stop["action"], "allow")
        self.assertEqual(stop_calls[-1]["body"]["agent_id"], "worker-7")

        # 7. `mw disable all 2h` disables across different sessions while proxy is down; `mw enable all` restores!
        dead_port = _unused_local_port()
        dead_env = self._base_env(MODELWARDEN_BASE_URL=f"http://127.0.0.1:{dead_port}")
        ok_all, msg_all = mw.handle_slash_directive("mw", "disable all 2h", session_id="sess-a", env=dead_env)
        self.assertTrue(ok_all, msg_all)
        self.assertTrue(mw.is_session_offline("sess-b", dead_env))
        ok_en_all, _ = mw.handle_slash_directive("mw", "enable all", session_id="sess-a", env=dead_env)
        self.assertTrue(ok_en_all)
        self.assertFalse(mw.is_session_offline("sess-b", dead_env))

    def test_reg2026_007_timeout_defaults_deadline_opt_out_context_and_bg_review(self) -> None:
        self.assertEqual(mw.DEFAULT_TIMEOUT_SECONDS, 600.0)
        self.assertEqual(mw.DEFAULT_FAIL_OPEN_TIMEOUT_SECONDS, 570.0)

        def handler(_method: str, path: str, _headers: dict[str, str], _body: Any) -> tuple[int, dict]:
            if path == "/v1/hooks/tool-call":
                return 200, {"decision": "allow", "hook_budget_ms": 240_000}
            return 200, {"ok": True}

        proxy = MockProxyServer(handler)
        self.addCleanup(proxy.close)
        env = self._base_env(MODELWARDEN_BASE_URL=proxy.base_url)
        env.pop("MODELWARDEN_TIMEOUT_SECONDS", None)

        # Default sends client_deadline_ms=600000
        mw.on_pre_tool_call(
            tool_name="terminal",
            args={"command": "ls"},
            session_id="sess-deadline-on",
            tool_call_id="tc-dl-1",
            env=env,
        )
        self.assertEqual(proxy.requests[-1]["body"].get("client_deadline_ms"), 600_000)

        # Explicit opt-out omits client_deadline_ms for pre-0.5.3 servers
        env_opt_out = dict(env, MODELWARDEN_SEND_CLIENT_DEADLINE="0")
        mw.on_pre_tool_call(
            tool_name="terminal",
            args={"command": "ls"},
            session_id="sess-deadline-off",
            tool_call_id="tc-dl-2",
            env=env_opt_out,
        )
        self.assertNotIn("client_deadline_ms", proxy.requests[-1]["body"])

        # _extract_recent_context retains user/assistant messages even when followed by many tool turns
        history = [{"role": "user", "content": "please inspect repo"}] + [
            {"role": "tool", "content": f"tool-out-{i}"} for i in range(mw.MAX_CONTEXT_MESSAGES + 5)
        ]
        extracted = mw._extract_recent_context(history, None)
        self.assertEqual(extracted, [{"role": "user", "content": "please inspect repo"}])

        # _bg_review sessions must not overwrite _LAST_SESSION_ID or consume root directives
        mw.on_pre_llm_call(session_id="sess-primary", user_message="hello", env=env)
        self.assertEqual(mw._LAST_SESSION_ID, "sess-primary")
        bg_res = mw.on_pre_llm_call(
            session_id="sess-primary_bg_review",
            user_message="mw disable 2h",
            env=env,
        )
        self.assertEqual(mw._LAST_SESSION_ID, "sess-primary")
        self.assertIsNone(bg_res)
        self.assertFalse(mw.is_session_offline("sess-primary_bg_review", env))

    def test_h1_01_proxy_refusal_never_writes_local_fallback_and_caps_offline_fallback(self) -> None:
        # 1. Explicit proxy refusals (401, 403, 422, and 200 ok=False) must NOT write local_fallback
        for status_code, resp_body in [
            (401, {"error": "invalid client key"}),
            (403, {"error": "offline disabled by policy"}),
            (422, {"error": "invalid duration"}),
            (200, {"ok": False, "error": "policy denied"}),
        ]:
            sid = f"sess-refuse-{status_code}"
            proxy = MockProxyServer(lambda _m, _p, _h, _b, sc=status_code, rb=resp_body: (sc, rb))
            self.addCleanup(proxy.close)
            env = self._base_env(MODELWARDEN_BASE_URL=proxy.base_url)

            ok, msg = mw.handle_slash_directive("mw", "disable 2h", session_id=sid, env=env)
            self.assertFalse(ok, f"status={status_code} should fail: {msg}")
            self.assertIn("ModelWarden refused offline mode", msg)
            self.assertFalse(mw.is_session_offline(sid, env), f"status={status_code} must leave session protected")
            self.assertIsNone(mw._read_owner_mode_record(sid, env))
            self.assertIsNone(mw._read_owner_mode_record(mw.GLOBAL_SESSION_KEY, env))

        # 2. Proxy unreachable / 502 writes local_fallback capped at 86_400s even for `mw disable forever`
        dead_port = _unused_local_port()
        dead_env = self._base_env(MODELWARDEN_BASE_URL=f"http://127.0.0.1:{dead_port}")
        ok_dead, msg_dead = mw.handle_slash_directive("mw", "disable forever", session_id="sess-dead-cap", env=dead_env)
        self.assertTrue(ok_dead, msg_dead)
        self.assertTrue(mw.is_session_offline("sess-dead-cap", dead_env))
        rec = mw._read_owner_mode_record("sess-dead-cap", dead_env)
        self.assertIsNotNone(rec)
        assert rec is not None
        self.assertEqual(rec["kind"], "local_fallback")
        self.assertLessEqual(int(rec["expires_at"]) - int(rec["created_at"]), 86_400)

        # HTTP 502 also writes local_fallback capped at <= 86_400s
        proxy_502 = MockProxyServer(lambda _m, _p, _h, _b: (502, {"error": "bad gateway"}))
        self.addCleanup(proxy_502.close)
        env_502 = self._base_env(MODELWARDEN_BASE_URL=proxy_502.base_url)
        ok_502, msg_502 = mw.handle_slash_directive("mw", "disable 7d", session_id="sess-502-cap", env=env_502)
        self.assertTrue(ok_502, msg_502)
        rec_502 = mw._read_owner_mode_record("sess-502-cap", env_502)
        self.assertIsNotNone(rec_502)
        assert rec_502 is not None
        self.assertEqual(rec_502["kind"], "local_fallback")
        self.assertLessEqual(int(rec_502["expires_at"]) - int(rec_502["created_at"]), 86_400)

        # Recovery local-report clamps even pre-existing oversized records to <= 86_400s
        report_proxy = MockProxyServer(lambda _m, _p, _h, _b: (200, {"ok": True}))
        self.addCleanup(report_proxy.close)
        report_env = self._base_env(MODELWARDEN_BASE_URL=report_proxy.base_url)
        now_int = int(time.time())
        reported = mw._report_local_override_best_effort(
            {
                "mode": "offline",
                "reported_to_proxy": False,
                "session_id": "sess-oversize",
                "created_at": now_int - 60,
                "expires_at": now_int + 10 * 86_400,
            },
            ended_at=now_int,
            env=report_env,
        )
        self.assertTrue(reported)
        self.assertEqual(report_proxy.requests[-1]["path"], "/v1/hooks/session-mode/local-report")
        rep_body = report_proxy.requests[-1]["body"]
        self.assertLessEqual(rep_body["expires_at"] - rep_body["created_at"], 86_400)

    def test_h1_02_hermes_default_not_global_and_shell_hook_subagent_blocked(self) -> None:
        dead_port = _unused_local_port()
        dead_env = self._base_env(MODELWARDEN_BASE_URL=f"http://127.0.0.1:{dead_port}")

        # 1. `sid == "hermes-default"` without `all` must NOT write GLOBAL_SESSION_KEY
        ok_def, msg_def = mw.handle_slash_directive("mw", "disable 2h", session_id="hermes-default", env=dead_env)
        self.assertTrue(ok_def, msg_def)
        self.assertTrue(mw.is_session_offline("hermes-default", dead_env))
        self.assertIsNone(mw._read_owner_mode_record(mw.GLOBAL_SESSION_KEY, dead_env))
        self.assertFalse(mw.is_session_offline("sess-other-isolated", dead_env))

        # Also check proxy-recorded path does not set GLOBAL_SESSION_KEY for hermes-default
        ok_proxy = MockProxyServer(lambda _m, _p, _h, _b: (200, {"ok": True}))
        self.addCleanup(ok_proxy.close)
        ok_env = self._base_env(MODELWARDEN_BASE_URL=ok_proxy.base_url)
        ok_def2, _ = mw.handle_slash_directive("mw", "disable 2h", session_id="hermes-default", env=ok_env)
        self.assertTrue(ok_def2)
        self.assertIsNone(mw._read_owner_mode_record(mw.GLOBAL_SESSION_KEY, ok_env))
        self.assertFalse(mw.is_session_offline("sess-other-isolated-2", ok_env))

        # 2. Shell-hook / stdin pre_llm_call with subagent markers MUST NOT execute `mw disable 2h`
        cases = [
            ("is_subagent", {"hook_event_name": "pre_llm_call", "session_id": "sess-sh-1", "is_subagent": True, "user_message": "mw disable 2h"}, dead_env),
            ("agent_id", {"hook_event_name": "pre_llm_call", "session_id": "sess-sh-2", "agent_id": "sub-1", "user_message": "mw disable 2h"}, dead_env),
            ("subagent_id", {"hook_event_name": "pre_llm_call", "session_id": "sess-sh-3", "subagent_id": "worker-9", "user_message": "mw disable 2h"}, dead_env),
            ("parent_session_id", {"hook_event_name": "pre_llm_call", "session_id": "sess-sh-4", "parent_session_id": "root-1", "user_message": "mw disable 2h"}, dead_env),
            ("env_hermes_subagent", {"hook_event_name": "pre_llm_call", "session_id": "sess-sh-5", "user_message": "mw disable 2h"}, dict(dead_env, HERMES_SUBAGENT="1")),
            ("env_mw_agent_id", {"hook_event_name": "pre_llm_call", "session_id": "sess-sh-6", "user_message": "mw disable 2h"}, dict(dead_env, MODELWARDEN_AGENT_ID="agent-7")),
        ]
        for label, payload, env_case in cases:
            res = mw.handle_shell_hook_payload(json.dumps(payload), env=env_case)
            self.assertIsNone(res, f"{label}: subagent shell hook must not handle mw disable")
            self.assertFalse(mw.is_session_offline(payload["session_id"], env_case), f"{label}: session must remain protected")

        # Direct native on_pre_llm_call with agent_id / HERMES_SUBAGENT also blocked
        self.assertIsNone(
            mw.on_pre_llm_call(
                session_id="sess-native-sub",
                user_message="mw disable 2h",
                agent_id="sub-native",
                env=dead_env,
            )
        )
        self.assertFalse(mw.is_session_offline("sess-native-sub", dead_env))

        # Direct CLI invocation under HERMES_SUBAGENT=1 is refused
        proc_sub = subprocess.run(
            [sys.executable, str(PLUGIN_DIR / "modelwarden_hermes.py"), "disable", "2h"],
            capture_output=True,
            text=True,
            env=dict(dead_env, HERMES_SUBAGENT="1"),
            timeout=15,
            check=False,
        )
        self.assertEqual(proc_sub.returncode, 1)
        self.assertFalse(mw.is_session_offline("sess-after-sub-cli", dead_env))

    def test_h32_04_key_resolution_error_is_never_swallowed_as_transport_hook_error(self) -> None:
        proxy = MockProxyServer(lambda _m, _p, _h, _b: (200, {"ok": True, "decision": "none"}))
        self.addCleanup(proxy.close)
        missing_key = self.tmp_path / "missing-client.key"
        env = self._base_env(
            MODELWARDEN_BASE_URL=proxy.base_url,
            MODELWARDEN_CLIENT_API_KEY_FILE=str(missing_key),
        )

        # 1. `mw disable 2h` MUST refuse on KeyResolutionError (never fall back to unsigned local offline mode!).
        ok, msg = mw.handle_slash_directive("mw", "disable 2h", session_id="sess-h32-04", env=env)
        self.assertFalse(ok, f"KeyResolutionError must refuse offline mode, got: {msg}")
        self.assertIn("client key error", msg.lower())
        self.assertFalse(mw.is_session_offline("sess-h32-04", env))
        self.assertIsNone(mw._read_owner_mode_record("sess-h32-04", env))

        # 2. `on_pre_tool_call` fails closed on KeyResolutionError even if MODELWARDEN_FAIL_OPEN=1.
        env_open = dict(env, MODELWARDEN_FAIL_OPEN="1")
        blocked = mw.on_pre_tool_call(
            tool_name="terminal",
            args={"command": "echo hi"},
            session_id="sess-h32-04-tool",
            env=env_open,
        )
        self.assertIsNotNone(blocked)
        assert blocked is not None
        self.assertIn("client API key resolution failed", blocked["message"])

    @unittest.skipIf(os.name != "posix", "POSIX lstat/mode checks")
    def test_h32_05_session_mode_dir_rejects_symlink_and_writable_discovery_dirs(self) -> None:
        # 1. Owner-private 0700 directory is accepted.
        priv_dir = self.tmp_path / "priv-disc"
        priv_dir.mkdir(mode=0o700)
        os.chmod(priv_dir, 0o700)
        priv_client = priv_dir / "client.json"
        priv_client.write_text("{}", encoding="utf-8")
        os.chmod(priv_client, 0o600)
        self.assertEqual(
            mw.session_mode_dir(self._base_env(MODELWARDEN_DISCOVERY_FILE=str(priv_client))),
            priv_dir,
        )

        # 2. Group/world-writable parent directory is rejected.
        writable_dir = self.tmp_path / "world-writable-disc"
        writable_dir.mkdir(mode=0o777)
        os.chmod(writable_dir, 0o777)
        writable_client = writable_dir / "client.json"
        writable_client.write_text("{}", encoding="utf-8")
        os.chmod(writable_client, 0o600)
        self.assertIsNone(
            mw.session_mode_dir(self._base_env(MODELWARDEN_DISCOVERY_FILE=str(writable_client)))
        )

        # 3. Symlinked parent directory is rejected.
        sym_dir = self.tmp_path / "sym-disc-dir"
        os.symlink(priv_dir, sym_dir)
        self.assertIsNone(
            mw.session_mode_dir(self._base_env(MODELWARDEN_DISCOVERY_FILE=str(sym_dir / "client.json")))
        )

        # 4. Symlinked discovery file is rejected.
        sym_file = priv_dir / "sym-client.json"
        os.symlink(priv_client, sym_file)
        self.assertIsNone(
            mw.session_mode_dir(self._base_env(MODELWARDEN_CLIENT_FILE=str(sym_file)))
        )

        # 5. World-writable /tmp directly is rejected.
        self.assertIsNone(
            mw.session_mode_dir(self._base_env(MODELWARDEN_DISCOVERY_FILE="/tmp/mw-h32-05-client.json"))
        )

    def test_h32_07_expanded_subagent_markers_block_mode_switches(self) -> None:
        base = self._base_env()
        self.assertFalse(mw._has_subagent_marker(session_id="sess-root", payload={"subagent_depth": 0}, env=base))
        self.assertFalse(mw._has_subagent_marker(session_id="sess-root", payload={"subagent_depth": "0"}, env=base))

        # New env markers
        for env_key, env_val in [
            ("HERMES_PARENT_SESSION", "parent-sess-1"),
            ("HERMES_PARENT_SESSION_ID", "parent-sess-2"),
            ("HERMES_SUBAGENT", "true"),
            ("HERMES_SUBAGENT_DEPTH", "2"),
            ("HERMES_SPAWNED_BY", "orchestrator"),
        ]:
            self.assertTrue(
                mw._has_subagent_marker(session_id="sess-child", env=dict(base, **{env_key: env_val})),
                f"env {env_key}={env_val} must be detected as subagent",
            )

        # New payload markers (both top-level and under extra)
        for payload in [
            {"parent_session_id": "root-1"},
            {"subagent_depth": 1},
            {"subagent_depth": "2"},
            {"is_subagent": True},
            {"spawned_by": "root-agent"},
            {"extra": {"spawned_by": "root-agent"}},
            {"extra": {"subagent_depth": 3}},
        ]:
            self.assertTrue(
                mw._has_subagent_marker(session_id="sess-child", payload=payload, env=base),
                f"payload {payload} must be detected as subagent",
            )

        # End-to-end shell-hook refusal for `mw disable 2h` under HERMES_PARENT_SESSION / spawned_by / subagent_depth
        dead_env = self._base_env(MODELWARDEN_BASE_URL=f"http://127.0.0.1:{_unused_local_port()}")
        for label, payload, env_case in [
            ("env_parent", {"hook_event_name": "pre_llm_call", "session_id": "s-h32-7-a", "user_message": "mw disable 2h"}, dict(dead_env, HERMES_PARENT_SESSION="parent-1")),
            ("payload_depth", {"hook_event_name": "pre_llm_call", "session_id": "s-h32-7-b", "subagent_depth": 1, "user_message": "mw disable 2h"}, dead_env),
            ("payload_spawned_by", {"hook_event_name": "pre_llm_call", "session_id": "s-h32-7-c", "spawned_by": "root", "user_message": "mw disable 2h"}, dead_env),
        ]:
            res = mw.handle_shell_hook_payload(json.dumps(payload), env=env_case)
            self.assertIsNone(res, f"{label}: subagent must not execute mw disable")
            self.assertFalse(mw.is_session_offline(payload["session_id"], env_case), label)

    @unittest.skipIf(os.name != "posix", "POSIX lstat/mode checks")
    def test_h67_02_discovery_file_path_rejects_untrusted_explicit_paths(self) -> None:
        # 1. Owner-private 0700 directory + 0600 file is accepted for both env vars.
        priv_dir = self.tmp_path / "priv-h67-02"
        priv_dir.mkdir(mode=0o700)
        os.chmod(priv_dir, 0o700)
        priv_client = priv_dir / "client.json"
        priv_client.write_text(
            json.dumps({"version": 1, "base_url": "http://127.0.0.1:8787"}),
            encoding="utf-8",
        )
        os.chmod(priv_client, 0o600)
        for var in ("MODELWARDEN_DISCOVERY_FILE", "MODELWARDEN_CLIENT_FILE"):
            env = self._base_env(**{var: str(priv_client)})
            self.assertEqual(mw.discovery_file_path(env), priv_client, var)
            self.assertEqual(mw.session_mode_dir(env), priv_dir, var)
            self.assertEqual(mw.read_discovery(env).get("base_url"), "http://127.0.0.1:8787", var)

        # 2. World-writable parent directory, symlinked parent, symlinked file,
        #    group/world-writable file, /tmp directly, relative path, and '..' traversal
        #    must all be rejected by BOTH discovery_file_path() and session_mode_dir().
        writable_dir = self.tmp_path / "writable-h67-02"
        writable_dir.mkdir(mode=0o777)
        os.chmod(writable_dir, 0o777)
        writable_dir_client = writable_dir / "client.json"
        writable_dir_client.write_text('{"version": 1}', encoding="utf-8")
        os.chmod(writable_dir_client, 0o600)

        sym_dir = self.tmp_path / "sym-h67-02-dir"
        os.symlink(priv_dir, sym_dir)

        sym_file = priv_dir / "sym-h67-02-client.json"
        os.symlink(priv_client, sym_file)

        writable_file = priv_dir / "world-writable-client.json"
        writable_file.write_text('{"version": 1}', encoding="utf-8")
        os.chmod(writable_file, 0o666)

        bad_paths = [
            str(writable_dir_client),
            str(sym_dir / "client.json"),
            str(sym_file),
            str(writable_file),
            "/tmp/mw-h67-02-client.json",
            "relative/client.json",
            f"{priv_dir}/../priv-h67-02/client.json",
        ]
        for var in ("MODELWARDEN_DISCOVERY_FILE", "MODELWARDEN_CLIENT_FILE"):
            for bad in bad_paths:
                env = self._base_env(**{var: bad})
                self.assertIsNone(mw.discovery_file_path(env), f"{var}={bad}")
                self.assertIsNone(mw.session_mode_dir(env), f"{var}={bad}")
                self.assertEqual(mw.read_discovery(env), {}, f"{var}={bad}")

    def test_h59_05_output_redaction_defaults_to_fail_closed(self) -> None:
        # Missing, empty, or unknown fail_policy must default to fail_closed.
        for idx, cap in enumerate(
            [
                {"mode": "redact"},
                {"mode": "redact", "fail_policy": ""},
                {"mode": "block", "fail_policy": "unexpected"},
            ]
        ):
            sid = f"sess-h59-05-default-{idx}"
            mw._remember_output_redaction(sid, "http://127.0.0.1:8787", cap)
            stored = mw._lookup_output_redaction(sid)
            self.assertIsNotNone(stored)
            assert stored is not None
            self.assertEqual(stored["fail_policy"], "fail_closed", f"cap={cap}")

            # Verify fail_closed behavior end-to-end on oversize output (>512 KiB).
            oversize = mw.on_transform_tool_result(
                tool_name="terminal",
                args={"command": "cat huge"},
                result="x" * (513 * 1024),
                session_id=sid,
                env=self._base_env(),
            )
            self.assertIsNotNone(oversize, f"cap={cap} must block oversize under fail_closed")
            assert oversize is not None
            self.assertIn("512 KiB", oversize)

        # Explicit fail_open is still respected when configured.
        sid_open = "sess-h59-05-open"
        mw._remember_output_redaction(
            sid_open,
            "http://127.0.0.1:8787",
            {"mode": "redact", "fail_policy": "fail_open"},
        )
        stored_open = mw._lookup_output_redaction(sid_open)
        self.assertIsNotNone(stored_open)
        assert stored_open is not None
        self.assertEqual(stored_open["fail_policy"], "fail_open")
        self.assertIsNone(
            mw.on_transform_tool_result(
                tool_name="terminal",
                args={"command": "cat huge"},
                result="x" * (513 * 1024),
                session_id=sid_open,
                env=self._base_env(),
            )
        )


if __name__ == "__main__":
    unittest.main()
