#!/usr/bin/env python3
"""Disposable stdio and HTTP-fixture tests for the CE Codex MCP server."""

from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock
from urllib.parse import urlsplit


PLUGIN_DIR = Path(__file__).resolve().parents[1]
SERVER = PLUGIN_DIR / "scripts" / "modelwarden_mcp.py"
sys.path.insert(0, str(PLUGIN_DIR / "scripts"))
MCP_SPEC = importlib.util.spec_from_file_location("modelwarden_mcp_controller_tests", SERVER)
assert MCP_SPEC is not None and MCP_SPEC.loader is not None
MCP_MODULE = importlib.util.module_from_spec(MCP_SPEC)
sys.modules[MCP_SPEC.name] = MCP_MODULE
MCP_SPEC.loader.exec_module(MCP_MODULE)


class FixtureHandler(BaseHTTPRequestHandler):
    health_mode = "ok"
    models_mode = "ok"
    requests: list[tuple[str, str | None]] = []

    def log_message(self, *_args: object) -> None:
        return

    def _send(self, status: int, value: object, content_type: str = "application/json") -> None:
        body = value if isinstance(value, bytes) else json.dumps(value).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            return

    def do_GET(self) -> None:  # noqa: N802 - stdlib handler protocol
        parsed = urlsplit(self.path)
        auth = self.headers.get("Authorization")
        type(self).requests.append((parsed.path, auth))
        if parsed.path == "/health":
            if type(self).health_mode == "header_drip":
                wire = b'HTTP/1.1 200 OK\r\nContent-Length: 15\r\nConnection: close\r\n\r\n{"status":"ok"}'
                for byte in wire:
                    try:
                        self.wfile.write(bytes([byte]))
                        self.wfile.flush()
                    except (BrokenPipeError, ConnectionResetError):
                        return
                    time.sleep(0.02)
                return
            if type(self).health_mode == "late_body_stall":
                self.send_response(200)
                self.send_header("Content-Length", "15")
                self.send_header("Connection", "close")
                self.end_headers()
                try:
                    self.wfile.write(b"{")
                    self.wfile.flush()
                    time.sleep(0.27)
                    self.wfile.write(b'"')
                    self.wfile.flush()
                    time.sleep(0.5)
                except (BrokenPipeError, ConnectionResetError):
                    return
                return
            if type(self).health_mode == "timeout":
                time.sleep(0.25)
                return
            if type(self).health_mode == "http_error":
                self._send(503, {"secret": "fixture-http-body-must-not-leak"})
                return
            if type(self).health_mode == "malformed":
                self._send(200, b"not-json")
                return
            if type(self).health_mode == "redirect":
                self.send_response(302)
                self.send_header("Location", "https://untrusted.example/health")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            if type(self).health_mode == "oversize":
                self._send(200, b"x" * (256 * 1024 + 1))
                return
            if type(self).health_mode == "drip":
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Connection", "close")
                self.end_headers()
                for chunk in (b'{"status":"', b"o", b"k", b'"}'):
                    try:
                        self.wfile.write(chunk)
                        self.wfile.flush()
                    except (BrokenPipeError, ConnectionResetError):
                        return
                    time.sleep(0.06)
                return
            self._send(200, {"status": "ok"})
            return
        if parsed.path == "/v1/models":
            display_name = "General"
            if type(self).models_mode == "secret_echo":
                display_name = "General Bearer LEAKEDTOKEN api_key=CREDSECRET https://u:p@example.test/v1?token=QUERYSECRET"
            self._send(
                200,
                {
                    "object": "list",
                    "data": [
                        {
                            "id": "general",
                            "object": "model",
                            "created": 0,
                            "owned_by": "modelwarden",
                            "name": "general",
                            "reasoning": True,
                            "upstream_unknown": "RAW-MODEL-CONTEXT",
                        }
                    ],
                    "models": [
                        {
                            "slug": "general",
                            "display_name": display_name,
                            "default_reasoning_level": "medium",
                            "supported_reasoning_levels": [{"effort": "medium", "description": "balanced"}],
                            "supports_reasoning_summaries": True,
                            "supports_reasoning_summary_parameter": True,
                            "context_window": None,
                            "max_context_window": None,
                            "multi_agent_version": "v2",
                            "unknown_catalog_field": "RAW-CATALOG-CONTEXT",
                        }
                    ],
                },
            )
            return
        self._send(404, {"error": {"code": "not_found"}})


class McpServerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        FixtureHandler.health_mode = "ok"
        FixtureHandler.models_mode = "ok"
        FixtureHandler.requests = []
        cls.httpd = ThreadingHTTPServer(("127.0.0.1", 0), FixtureHandler)
        cls.thread = threading.Thread(target=cls.httpd.serve_forever, daemon=True)
        cls.thread.start()
        cls.base_url = f"http://127.0.0.1:{cls.httpd.server_port}"
        cls.codex_home_fixture = tempfile.TemporaryDirectory()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.httpd.shutdown()
        cls.httpd.server_close()
        cls.thread.join(timeout=2)
        cls.codex_home_fixture.cleanup()

    def setUp(self) -> None:
        FixtureHandler.health_mode = "ok"
        FixtureHandler.models_mode = "ok"
        FixtureHandler.requests.clear()

    def env(self, **values: str) -> dict[str, str]:
        result = os.environ.copy()
        for key in (
            "MODELWARDEN_BASE_URL",
            "MODELWARDEN_CLIENT_API_KEY",
            "MODELWARDEN_CLIENT_API_KEY_FILE",
            "MODELWARDEN_MCP_CONNECT_TIMEOUT_SECONDS",
            "MODELWARDEN_MCP_REQUEST_TIMEOUT_SECONDS",
            "MODELWARDEN_MCP_TOOL_DEADLINE_SECONDS",
            "MODELWARDEN_CODEX_HOME",
            "CODEX_HOME",
        ):
            result.pop(key, None)
        result.update(
            {
                "MODELWARDEN_BASE_URL": self.base_url,
                "MODELWARDEN_CODEX_HOME": self.codex_home_fixture.name,
                # Stale-trust B0: the server's hook watch reads the home the hook reads
                # (CODEX_HOME, else HOME/.codex). A scratch home for both, so no session
                # here can read a real ~/.codex or reach the proxy it names.
                "CODEX_HOME": self.codex_home_fixture.name,
                "HOME": self.codex_home_fixture.name,
                **values,
            }
        )
        return result

    def assert_scratch_home(self, env: dict[str, str]) -> None:
        scratch = os.path.realpath(tempfile.gettempdir())
        for name in ("CODEX_HOME", "HOME"):
            self.assertTrue(os.path.realpath(env[name]).startswith(scratch + os.sep), f"{name} is not a scratch folder")

    def session(self, messages: list[object], env: dict[str, str] | None = None) -> list[dict[str, object]]:
        self.assert_scratch_home(env or self.env())
        process = subprocess.Popen(
            [sys.executable, str(SERVER)],
            cwd=PLUGIN_DIR,
            env=env or self.env(),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        wire = "\n".join(message if isinstance(message, str) else json.dumps(message) for message in messages) + "\n"
        stdout, stderr = process.communicate(wire, timeout=5)
        self.assertEqual(process.returncode, 0, stderr)
        self.assertEqual(stderr, "")
        return [json.loads(line) for line in stdout.splitlines() if line.strip()]

    def initialize(self, *extra: object, env: dict[str, str] | None = None) -> list[dict[str, object]]:
        messages: list[object] = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05"}},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            *extra,
            {"jsonrpc": "2.0", "id": 99, "method": "shutdown"},
        ]
        return self.session(messages, env)

    def test_initialize_lists_bounded_diagnostics_and_codex_controls(self) -> None:
        responses = self.initialize({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        self.assertEqual(responses[0]["result"]["serverInfo"], {"name": "modelwarden-codex", "version": "0.4.23"})
        tools = responses[1]["result"]["tools"]
        names = {entry["name"] for entry in tools}
        self.assertEqual(
            names,
            {
                "modelwarden_health",
                "modelwarden_models",
                "modelwarden_codex_status",
                "modelwarden_codex_setup",
                "modelwarden_codex_select",
                "modelwarden_codex_refresh",
                "modelwarden_codex_activate",
                "modelwarden_codex_deactivate",
                "modelwarden_codex_uninstall",
                "modelwarden_codex_hooks_mode",
            },
        )
        self.assertNotIn("mcpServers", json.dumps(tools))
        by_name = {entry["name"]: entry for entry in tools}
        for name in {"modelwarden_health", "modelwarden_models", "modelwarden_codex_status"}:
            self.assertTrue(by_name[name]["annotations"]["readOnlyHint"])
            self.assertFalse(by_name[name]["annotations"]["destructiveHint"])
        for name in {
            "modelwarden_codex_setup",
            "modelwarden_codex_select",
            "modelwarden_codex_refresh",
            "modelwarden_codex_activate",
            "modelwarden_codex_deactivate",
            "modelwarden_codex_uninstall",
            "modelwarden_codex_hooks_mode",
        }:
            self.assertFalse(by_name[name]["annotations"]["readOnlyHint"])
        self.assertTrue(by_name["modelwarden_codex_uninstall"]["annotations"]["destructiveHint"])
        setup_schema = by_name["modelwarden_codex_setup"]["inputSchema"]
        self.assertEqual(setup_schema["properties"]["disable_auth"]["type"], "boolean")

    def test_package_identity_and_manifest_launch_keep_codex_controls_available(self) -> None:
        plugin = json.loads((PLUGIN_DIR / ".codex-plugin" / "plugin.json").read_text(encoding="utf-8"))
        self.assertEqual(plugin["name"], "modelwarden-codex")
        self.assertEqual(plugin["version"], "0.4.23")
        self.assertEqual(plugin["interface"]["displayName"], "ModelWarden for Codex")
        # Hooks are found at the conventional hooks/hooks.json (no manifest field) and stay
        # inert until hooks mode is enabled (Codex ignores untrusted hooks).
        self.assertNotIn("hooks", plugin)
        self.assertEqual(
            sorted(entry.name for entry in (PLUGIN_DIR / "hooks").iterdir() if entry.name != "__pycache__"),
            ["hooks.json", "modelwarden_hook.py", "run-hook.sh"],
        )
        self.assertFalse((PLUGIN_DIR / ".claude-plugin").exists())
        manifest = json.loads((PLUGIN_DIR / plugin["mcpServers"]).read_text(encoding="utf-8"))
        self.assertEqual(set(manifest["mcpServers"]), {"modelwarden-codex"})
        server = manifest["mcpServers"]["modelwarden-codex"]

        messages = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05"}},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "modelwarden_health", "arguments": {}}},
            {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "modelwarden_codex_status", "arguments": {}}},
            {"jsonrpc": "2.0", "id": 99, "method": "shutdown"},
        ]
        with tempfile.TemporaryDirectory(prefix="mw-codex-identity-") as codex_home:
            environment = self.env(MODELWARDEN_CODEX_HOME=codex_home, HOME=codex_home)
            self.assert_scratch_home(environment)
            process = subprocess.run(
                [server["command"], *server["args"]],
                cwd=PLUGIN_DIR / server["cwd"],
                env=environment,
                input="\n".join(json.dumps(message) for message in messages) + "\n",
                capture_output=True,
                text=True,
                timeout=5,
            )
            self.assertEqual(process.returncode, 0, process.stderr)
            self.assertEqual(process.stderr, "")
            responses = [json.loads(line) for line in process.stdout.splitlines() if line.strip()]
            self.assertEqual(responses[0]["result"]["serverInfo"], {"name": plugin["name"], "version": plugin["version"]})
            advertised_tools = {tool["name"] for tool in responses[1]["result"]["tools"]}
            self.assertEqual(advertised_tools, set(server["enabled_tools"]))
            self.assertTrue(responses[2]["result"]["structuredContent"]["ok"])
            self.assertEqual(responses[3]["result"]["structuredContent"], {"ok": True, "action": "status", "installed": False})
            self.assertEqual(list(Path(codex_home).iterdir()), [])
        self.assertEqual(FixtureHandler.requests, [("/health", None)])

    def test_empty_resource_discovery_is_supported_for_stock_hosts(self) -> None:
        responses = self.initialize(
            {"jsonrpc": "2.0", "id": 2, "method": "resources/list", "params": {}},
            {"jsonrpc": "2.0", "id": 3, "method": "resources/templates/list", "params": {}},
        )
        capabilities = responses[0]["result"]["capabilities"]
        self.assertEqual(capabilities["resources"], {"subscribe": False, "listChanged": False})
        self.assertEqual(responses[1]["result"], {"resources": []})
        self.assertEqual(responses[2]["result"], {"resourceTemplates": []})

    def test_codex_status_is_safe_before_setup(self) -> None:
        responses = self.initialize(
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "modelwarden_codex_status", "arguments": {}}}
        )
        result = responses[1]["result"]["structuredContent"]
        self.assertEqual(result, {"ok": True, "action": "status", "installed": False})

    def test_public_tools_use_only_client_credential_and_redact_output(self) -> None:
        FixtureHandler.models_mode = "secret_echo"
        with tempfile.TemporaryDirectory() as directory:
            key_file = Path(directory) / "client-key"
            key_file.write_text("INFERENCE\n", encoding="utf-8")
            responses = self.initialize(
                {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "modelwarden_health", "arguments": {}}},
                {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "modelwarden_models", "arguments": {}}},
                env=self.env(MODELWARDEN_CLIENT_API_KEY_FILE=str(key_file)),
            )
        self.assertTrue(responses[1]["result"]["structuredContent"]["ok"])
        self.assertTrue(responses[2]["result"]["structuredContent"]["ok"])
        rendered = json.dumps(responses[2])
        for secret in ("INFERENCE", "LEAKEDTOKEN", "CREDSECRET", "QUERYSECRET", "RAW-MODEL-CONTEXT", "RAW-CATALOG-CONTEXT"):
            self.assertNotIn(secret, rendered)
        self.assertIn("[REDACTED]", rendered)
        self.assertIn(("/v1/models", "Bearer INFERENCE"), FixtureHandler.requests)
        self.assertNotIn(("/health", "Bearer INFERENCE"), FixtureHandler.requests)

    def test_stock_codex_tool_metadata_is_accepted_without_becoming_authority(self) -> None:
        metadata = {
            "callId": "fixture-call",
            "itemId": "fixture-item",
            "plugin_id": "modelwarden-codex@personal",
            "progressToken": 1,
            "threadId": "fixture-thread",
            "x-codex-turn-metadata": {"turn_id": "fixture-turn"},
            "MODELWARDEN_BASE_URL": "http://127.0.0.1:1/metadata-must-not-route",
            "authorization": "UNTRUSTED-METADATA-SECRET",
        }
        responses = self.initialize(
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "modelwarden_health", "arguments": {}, "_meta": metadata}},
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "modelwarden_health", "arguments": {}, "_meta": []}},
            env=self.env(),
        )
        self.assertTrue(responses[1]["result"]["structuredContent"]["ok"])
        self.assertEqual(responses[2]["error"]["data"]["code"], "invalid_tool_metadata")
        self.assertEqual(FixtureHandler.requests, [("/health", None)])
        self.assertNotIn("UNTRUSTED-METADATA-SECRET", json.dumps(responses))
        self.assertNotIn("fixture-thread", json.dumps(responses))

    def test_total_deadline_limits_header_and_body_drips(self) -> None:
        for mode in ("header_drip", "late_body_stall"):
            with self.subTest(mode=mode):
                FixtureHandler.health_mode = mode
                started = time.monotonic()
                responses = self.initialize(
                    {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "modelwarden_health", "arguments": {}}},
                    env=self.env(
                        MODELWARDEN_MCP_CONNECT_TIMEOUT_SECONDS="1",
                        MODELWARDEN_MCP_REQUEST_TIMEOUT_SECONDS="1",
                        MODELWARDEN_MCP_TOOL_DEADLINE_SECONDS="0.30",
                    ),
                )
                elapsed = time.monotonic() - started
                self.assertEqual(responses[1]["result"]["structuredContent"]["error"]["code"], "timeout")
                self.assertLess(elapsed, 0.50, f"{mode} escaped the total deadline")

    def test_http_error_timeout_and_malformed_json_are_truthful(self) -> None:
        FixtureHandler.health_mode = "http_error"
        responses = self.initialize(
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "modelwarden_health", "arguments": {}}}
        )
        error = responses[1]["result"]["structuredContent"]["error"]
        self.assertEqual(error["code"], "http_error")
        self.assertEqual(error["status"], 503)
        self.assertNotIn("fixture-http-body-must-not-leak", json.dumps(responses[1]))

        FixtureHandler.health_mode = "timeout"
        timeout_env = self.env(
            MODELWARDEN_MCP_CONNECT_TIMEOUT_SECONDS="0.05",
            MODELWARDEN_MCP_REQUEST_TIMEOUT_SECONDS="0.05",
        )
        responses = self.initialize(
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "modelwarden_health", "arguments": {}}},
            env=timeout_env,
        )
        self.assertEqual(responses[1]["result"]["structuredContent"]["error"]["code"], "timeout")

        FixtureHandler.health_mode = "malformed"
        responses = self.initialize(
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "modelwarden_health", "arguments": {}}}
        )
        self.assertEqual(responses[1]["result"]["structuredContent"]["error"]["code"], "schema_error")

        FixtureHandler.health_mode = "redirect"
        responses = self.initialize(
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "modelwarden_health", "arguments": {}}},
            env=self.env(MODELWARDEN_CLIENT_API_KEY="INFERENCE"),
        )
        self.assertEqual(responses[1]["result"]["structuredContent"]["error"]["code"], "redirect_rejected")
        self.assertNotIn("untrusted.example", json.dumps(responses[1]))
        self.assertNotIn(("/health", "Bearer INFERENCE"), FixtureHandler.requests)

        FixtureHandler.health_mode = "oversize"
        responses = self.initialize(
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "modelwarden_health", "arguments": {}}}
        )
        self.assertEqual(responses[1]["result"]["structuredContent"]["error"]["code"], "response_too_large")

        FixtureHandler.health_mode = "drip"
        responses = self.initialize(
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "modelwarden_health", "arguments": {}}},
            env=self.env(
                MODELWARDEN_MCP_CONNECT_TIMEOUT_SECONDS="0.10",
                MODELWARDEN_MCP_REQUEST_TIMEOUT_SECONDS="0.10",
                MODELWARDEN_MCP_TOOL_DEADLINE_SECONDS="0.15",
            ),
        )
        self.assertEqual(responses[1]["result"]["structuredContent"]["error"]["code"], "timeout")

    def test_malformed_json_and_unknown_tool_never_print_diagnostics(self) -> None:
        deep = "{" + '"a":{' * 40 + '"x":1' + "}" * 40 + "}"
        oversized = "{" + '"x":"' + ("x" * (128 * 1024)) + '"}'
        responses = self.session(
            [
                "{not-json",
                deep,
                oversized,
                {"jsonrpc": "2.0", "id": {"not": "scalar"}, "method": "ping"},
                {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "modelwarden_health", "arguments": {}, "path": "/arbitrary"}},
                {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "../arbitrary", "arguments": {}}},
                {"jsonrpc": "2.0", "id": 99, "method": "shutdown"},
            ],
            self.env(),
        )
        self.assertEqual(responses[0]["error"]["code"], -32700)
        self.assertEqual(responses[1]["error"]["code"], -32600)
        self.assertEqual(responses[2]["error"]["code"], -32600)
        self.assertEqual(responses[3]["error"]["code"], -32600)
        self.assertEqual(responses[4]["error"]["code"], -32602)
        self.assertEqual(responses[5]["error"]["code"], -32602)
        self.assertNotIn("arbitrary", json.dumps(responses[5]))

    def test_bad_credential_configuration_is_rejected(self) -> None:
        oversized = "C" * (16 * 1024 + 1)
        responses = self.initialize(
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "modelwarden_health", "arguments": {}}},
            env=self.env(MODELWARDEN_CLIENT_API_KEY=oversized),
        )
        self.assertEqual(responses[1]["result"]["structuredContent"]["error"]["code"], "configuration_error")
        self.assertNotIn(oversized, json.dumps(responses[1]))

        responses = self.initialize(
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "modelwarden_health", "arguments": {}}},
            env=self.env(MODELWARDEN_CLIENT_API_KEY="clé"),
        )
        self.assertEqual(responses[1]["result"]["structuredContent"]["error"]["code"], "configuration_error")
        self.assertNotIn("clé", json.dumps(responses[1]))

    def test_controller_deadline_is_forwarded_to_local_status_and_uninstall(self) -> None:
        deadline = time.monotonic() + 1.0
        with mock.patch.object(MCP_MODULE, "_ensure_background_refresh"), mock.patch.object(
            MCP_MODULE.modelwarden_codex,
            "status",
            return_value={"ok": True},
        ) as status:
            self.assertEqual(
                MCP_MODULE._controller_tool("status", {}, deadline=deadline),
                {"ok": True},
            )
        status.assert_called_once_with(deadline=deadline)

        with mock.patch.object(MCP_MODULE, "_ensure_background_refresh"), mock.patch.object(
            MCP_MODULE.modelwarden_codex,
            "uninstall",
            return_value={"ok": True},
        ) as uninstall:
            self.assertEqual(
                MCP_MODULE._controller_tool("uninstall", {}, deadline=deadline),
                {"ok": True},
            )
        uninstall.assert_called_once_with(deadline=deadline)

    def test_two_process_sessions_have_independent_stdio_state(self) -> None:
        first = self.initialize(
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "modelwarden_health", "arguments": {}}}
        )
        second = self.initialize(
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "modelwarden_health", "arguments": {}}}
        )
        self.assertTrue(first[1]["result"]["structuredContent"]["ok"])
        self.assertTrue(second[1]["result"]["structuredContent"]["ok"])

    def test_coordinator_is_restarted_after_the_tracked_thread_exits(self) -> None:
        class FakeThread:
            def __init__(self, alive: bool) -> None:
                self.alive = alive

            def is_alive(self) -> bool:
                return self.alive

        first = FakeThread(False)
        second = FakeThread(True)
        old_thread = MCP_MODULE._BACKGROUND_THREAD
        MCP_MODULE._BACKGROUND_THREAD = first
        try:
            with mock.patch.object(
                MCP_MODULE.modelwarden_codex,
                "start_background_refresh",
                return_value=second,
            ) as starter:
                MCP_MODULE._ensure_background_refresh()
                starter.assert_called_once_with()
                self.assertIs(MCP_MODULE._BACKGROUND_THREAD, second)
        finally:
            MCP_MODULE._BACKGROUND_THREAD = old_thread


if __name__ == "__main__":
    unittest.main()
