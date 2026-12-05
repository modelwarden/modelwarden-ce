#!/usr/bin/env python3
"""Disposable stdio and HTTP-fixture tests for the read-only MCP server."""

from __future__ import annotations

import json
import importlib.util
import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit
from unittest import mock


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
    provider_mode = "ok"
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
                # Each byte arrives within the socket timeout, but the whole
                # header must still obey the tool's total deadline.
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
                    self.wfile.write(b'{')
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
            self._send(
                200,
                {
                    "object": "list",
                    "data": [{
                        "id": "general",
                        "object": "model",
                        "created": 0,
                        "owned_by": "modelwarden",
                        "name": "general",
                        "reasoning": True,
                        "upstream_unknown": "RAW-MODEL-CONTEXT",
                    }],
                    "models": [{
                        "slug": "general",
                        "display_name": "General",
                        "default_reasoning_level": "medium",
                        "supported_reasoning_levels": [{"effort": "medium", "description": "balanced"}],
                        "supports_reasoning_summaries": True,
                        "supports_reasoning_summary_parameter": True,
                        "context_window": None,
                        "max_context_window": None,
                        "multi_agent_version": "v2",
                        "unknown_catalog_field": "RAW-CATALOG-CONTEXT",
                    }],
                },
            )
            return
        if parsed.path == "/admin/api/v1/providers":
            if auth != "Bearer ADMIN":
                self._send(401, {"error": "wrong-authority"})
                return
            if type(self).provider_mode == "slow":
                time.sleep(0.11)
            self._send(
                200,
                {
                    "routes": [
                        {
                            "model": "general",
                            "providers": [
                                {
                                    "name": "fixture",
                                    "endpoint": "https://upstream.example/v1?api_key=QUERYSECRET",
                                    "format": "openai_responses",
                                    "priority": 0,
                                    "status": "configured INFERENCE",
                                    "chatgpt_subscription_mode": False,
                                    "auth": {
                                        "type": "api_key",
                                        "credential_ref": "CREDENTIALSECRET",
                                        "status": "configured",
                                        "account_email": "ACCOUNTSECRET",
                                    },
                                    "upstream_unknown": "RAW-UPSTREAM-CONFIG",
                                }
                            ],
                        }
                    ],
                    "unassigned": [],
                    "cache": {"provider_ttl_sec": 30, "route_ttl_sec": 30},
                    "message": "authorization: Bearer BODYSECRET",
                },
            )
            return
        if parsed.path == "/admin/api/v1/providers/health":
            if auth != "Bearer ADMIN":
                self._send(401, {"error": "wrong-authority"})
                return
            if type(self).provider_mode == "slow":
                time.sleep(0.11)
            if type(self).provider_mode == "mixed_variants":
                self._send(200, [
                    {
                        "identity": {
                            "kind": "catalog",
                            "provider_ref": "fixture",
                            "route_name": "RAW-INLINE-FIELD",
                            "index": 91,
                        },
                        "provider_revision": "rev-catalog",
                        "name": "catalog-fixture",
                        "model": "general",
                        "status": "healthy",
                        "latency_ms": 12,
                        "stale": False,
                        "generation": 1,
                    },
                    {
                        "identity": {
                            "kind": "inline",
                            "route_name": "inline-fixture",
                            "index": 2,
                            "provider_ref": "RAW-CATALOG-FIELD",
                        },
                        "provider_revision": "rev-inline",
                        "name": "inline-fixture",
                        "model": "general",
                        "status": "healthy",
                        "latency_ms": 13,
                        "stale": False,
                        "generation": 2,
                    },
                ])
                return
            self._send(200, [{
                "identity": {"kind": "catalog", "provider_ref": "fixture"},
                "provider_revision": "rev-1",
                "name": "fixture",
                "endpoint": "https://upstream.example/v1?token=ENDPOINTSECRET",
                "format": "openai_responses",
                "auth_style": "bearer",
                "account_ref": "ACCOUNTSECRET",
                "transport_ref": "TRANSPORTSECRET",
                "model": "general",
                "status": "healthy",
                "latency_ms": 12,
                "checked_at": 123,
                "stale": False,
                "detail": "raw provider detail SECRETDETAIL",
                "auth_status": "configured",
                "generation": 1,
                "token": "HEALTHSECRET",
            }])
            return
        if parsed.path == "/admin/api/v1/audit":
            if auth != "Bearer ADMIN":
                self._send(401, {"error": "wrong-authority"})
                return
            limit = parse_qs(parsed.query).get("limit", [""])[0]
            self._send(200, {"events": [{
                "allocation_id": "allocation-1",
                "timestamp": "2026-09-14T12:00:00Z",
                "event_id": "event-1",
                "session_id": "session-1",
                "trace_id": "trace-1",
                "call_id": "call_C1_mcp_audit_identity",
                "provider": "fixture",
                "model": "general",
                "tool_name": "shell",
                "tool_args_redacted": {"prompt": "RAW-AUDIT-ARGUMENT"},
                "args_hash": 12,
                "heuristic_result": "allow",
                "judge_result": "allow",
                "final_action": "allow",
                "risk_level": "low",
                "latency_ms": 4,
                "wire_format": "openai",
                "upstream_provider_name": "fixture",
                "upstream_model": "general",
                "judge_reasoning": "RAW-JUDGE-PROMPT",
                "judge_attempt_count": 1,
                "cache_creation_input_tokens": 3,
                "cache_read_input_tokens": 5,
                "dlp_verdict": "none",
                "dlp_categories": [],
                "approval_state": "approved",
                "approval_token": "AUDITSECRET",
                "customer_context": "RAW-AUDIT-CONTEXT",
            }], "count": 1, "limit": int(limit)})
            return
        if parsed.path == "/admin/api/v1/errors":
            if auth != "Bearer ADMIN":
                self._send(401, {"error": "wrong-authority"})
                return
            self._send(200, {"groups": [{
                "id": "error-1",
                "category": "upstream",
                "severity": "error",
                "message": "token=ERRORSECRET raw context must not escape",
                "count": 2,
                "first_seen_ms": 10,
                "last_seen_ms": 20,
                "timestamp_ms": 20,
                "fingerprint": "fingerprint-1",
                "sample_stack": "RAW-STACK",
                "metadata": {"prompt": "RAW-ERROR-CONTEXT"},
            }], "total": 1, "limit": 20})
            return
        self._send(404, {"error": "fixture-not-found"})

class McpServerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        FixtureHandler.health_mode = "ok"
        FixtureHandler.provider_mode = "ok"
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
        FixtureHandler.provider_mode = "ok"
        FixtureHandler.requests.clear()

    def env(self, **values: str) -> dict[str, str]:
        result = os.environ.copy()
        for key in (
            "MODELWARDEN_BASE_URL",
            "MODELWARDEN_CLIENT_API_KEY",
            "MODELWARDEN_CLIENT_API_KEY_FILE",
            "MODELWARDEN_ADMIN_BEARER",
            "MODELWARDEN_ADMIN_BEARER_FILE",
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
                **values,
            }
        )
        return result

    def session(self, messages: list[object], env: dict[str, str] | None = None) -> list[dict[str, object]]:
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
        self.assertEqual(responses[0]["result"]["serverInfo"], {"name": "modelwarden-codex", "version": "0.4.22"})
        tools = responses[1]["result"]["tools"]
        names = {entry["name"] for entry in tools}
        self.assertEqual(
            names,
            {
                "modelwarden_health",
                "modelwarden_models",
                "modelwarden_provider_status",
                "modelwarden_audit_recent",
                "modelwarden_errors_recent",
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
        for name in {
            "modelwarden_health",
            "modelwarden_models",
            "modelwarden_provider_status",
            "modelwarden_audit_recent",
            "modelwarden_errors_recent",
            "modelwarden_codex_status",
        }:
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
        self.assertEqual(plugin["version"], "0.4.22")
        self.assertEqual(plugin["interface"]["displayName"], "ModelWarden for Codex")
        # Hooks are found at the conventional hooks/hooks.json (no manifest field) and stay
        # inert until hooks mode is enabled (Codex ignores untrusted hooks).
        self.assertNotIn("hooks", plugin)
        self.assertEqual(
            sorted(
                entry.name
                for entry in (PLUGIN_DIR / "hooks").iterdir()
                if entry.name != "__pycache__"
            ),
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

    def test_manifest_prompts_for_retained_codex_controls(self) -> None:
        manifest = json.loads((PLUGIN_DIR / ".mcp.json").read_text(encoding="utf-8"))
        server = manifest["mcpServers"]["modelwarden-codex"]
        prompts = {
            "modelwarden_codex_setup",
            "modelwarden_codex_select",
            "modelwarden_codex_refresh",
            "modelwarden_codex_activate",
            "modelwarden_codex_deactivate",
            "modelwarden_codex_uninstall",
            "modelwarden_codex_hooks_mode",
        }
        self.assertTrue(prompts.issubset(server["enabled_tools"]))
        self.assertEqual(set(server["tools"]), prompts)
        for name in prompts:
            self.assertEqual(server["tools"][name]["approval_mode"], "prompt")
        self.assertEqual(server["default_tools_approval_mode"], "approve")

    def test_codex_status_is_safe_before_setup(self) -> None:
        responses = self.initialize(
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "modelwarden_codex_status", "arguments": {}},
            }
        )
        result = responses[1]["result"]["structuredContent"]
        self.assertEqual(result, {"ok": True, "action": "status", "installed": False})

    def test_public_tools_use_only_client_credential(self) -> None:
        responses = self.initialize(
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "modelwarden_health", "arguments": {}}},
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "modelwarden_models", "arguments": {}}},
            env=self.env(MODELWARDEN_CLIENT_API_KEY="INFERENCE"),
        )
        self.assertTrue(responses[1]["result"]["structuredContent"]["ok"])
        self.assertTrue(responses[2]["result"]["structuredContent"]["ok"])
        self.assertIn(("/v1/models", "Bearer INFERENCE"), FixtureHandler.requests)
        self.assertNotIn(("/health", "Bearer INFERENCE"), FixtureHandler.requests)

    def test_stock_codex_tool_metadata_is_accepted_without_becoming_authority(self) -> None:
        metadata = {
            "callId": "fixture-call", "itemId": "fixture-item",
            "plugin_id": "modelwarden-codex@personal", "progressToken": 1,
            "threadId": "fixture-thread", "x-codex-turn-metadata": {"turn_id": "fixture-turn"},
            "MODELWARDEN_BASE_URL": "http://127.0.0.1:1/metadata-must-not-route",
            "authorization": "UNTRUSTED-METADATA-SECRET",
        }
        responses = self.initialize(
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {
                "name": "modelwarden_health", "arguments": {}, "_meta": metadata,
            }},
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {
                "name": "modelwarden_provider_status", "arguments": {}, "_meta": metadata,
            }},
            {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {
                "name": "modelwarden_health", "arguments": {}, "_meta": [],
            }},
            env=self.env(),
        )
        self.assertTrue(responses[1]["result"]["structuredContent"]["ok"])
        self.assertEqual(responses[2]["result"]["structuredContent"]["error"]["code"], "auth_required")
        self.assertEqual(responses[3]["error"]["data"]["code"], "invalid_tool_metadata")
        self.assertEqual(FixtureHandler.requests, [("/health", None)])
        self.assertNotIn("UNTRUSTED-METADATA-SECRET", json.dumps(responses))
        self.assertNotIn("fixture-thread", json.dumps(responses))

    def test_admin_authority_is_required_and_not_inferred(self) -> None:
        responses = self.initialize(
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "modelwarden_provider_status", "arguments": {}}},
            env=self.env(MODELWARDEN_CLIENT_API_KEY="INFERENCE"),
        )
        result = responses[1]["result"]
        self.assertTrue(result["isError"])
        self.assertEqual(result["structuredContent"]["error"]["code"], "auth_required")
        self.assertNotIn("INFERENCE", json.dumps(result))
        self.assertEqual(FixtureHandler.requests, [])

    def test_admin_file_ref_and_recursive_redaction(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            credential_file = Path(directory) / "admin-bearer"
            credential_file.write_text("ADMIN\n", encoding="utf-8")
            responses = self.initialize(
                {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "modelwarden_provider_status", "arguments": {}}},
                env=self.env(
                    MODELWARDEN_CLIENT_API_KEY="INFERENCE",
                    MODELWARDEN_ADMIN_BEARER_FILE=str(credential_file),
                ),
            )
        result = responses[1]["result"]
        self.assertFalse(result["isError"])
        rendered = json.dumps(result)
        for secret in (
            "INFERENCE", "CREDENTIALSECRET", "QUERYSECRET", "BODYSECRET", "HEALTHSECRET",
            "ACCOUNTSECRET", "TRANSPORTSECRET", "ENDPOINTSECRET", "SECRETDETAIL",
        ):
            self.assertNotIn(secret, rendered)
        self.assertIn("[REDACTED]", rendered)
        self.assertIn(("/admin/api/v1/providers", "Bearer ADMIN"), FixtureHandler.requests)

    def test_endpoint_projections_omit_raw_context_and_keep_safe_metrics(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            credential_file = Path(directory) / "admin-bearer"
            credential_file.write_text("ADMIN\n", encoding="utf-8")
            responses = self.initialize(
                {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "modelwarden_models", "arguments": {}}},
                {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "modelwarden_audit_recent", "arguments": {"limit": 5}}},
                {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "modelwarden_errors_recent", "arguments": {"limit": 5}}},
                env=self.env(
                    MODELWARDEN_CLIENT_API_KEY="INFERENCE",
                    MODELWARDEN_ADMIN_BEARER_FILE=str(credential_file),
                ),
            )
        models = responses[1]["result"]["structuredContent"]["data"]
        self.assertEqual(models["models"][0]["slug"], "general")
        self.assertIsNone(models["models"][0]["context_window"])
        self.assertIsNone(models["models"][0]["max_context_window"])
        self.assertNotIn("RAW-MODEL-CONTEXT", json.dumps(models))
        self.assertNotIn("RAW-CATALOG-CONTEXT", json.dumps(models))

        audit = responses[2]["result"]["structuredContent"]["data"]
        event = audit["events"][0]
        self.assertEqual(event["event_id"], "event-1")
        self.assertEqual(event["call_id"], "call_C1_mcp_audit_identity")
        self.assertEqual(event["cache_creation_input_tokens"], 3)
        self.assertNotIn("RAW-AUDIT-ARGUMENT", json.dumps(audit))
        self.assertNotIn("RAW-AUDIT-CONTEXT", json.dumps(audit))
        self.assertNotIn("RAW-JUDGE-PROMPT", json.dumps(audit))
        self.assertNotIn("AUDITSECRET", json.dumps(audit))

        errors = responses[3]["result"]["structuredContent"]["data"]
        self.assertEqual(errors["groups"][0]["id"], "error-1")
        self.assertEqual(errors["groups"][0]["count"], 2)
        self.assertNotIn("RAW-ERROR-CONTEXT", json.dumps(errors))
        self.assertNotIn("RAW-STACK", json.dumps(errors))
        self.assertNotIn("ERRORSECRET", json.dumps(errors))

    def test_audit_page_discloses_a_partial_answer(self) -> None:
        """Completeness metadata reaches the agent."""
        partial = MCP_MODULE._project_audit({
            "events": [{"tool_name": "shell"}],
            "count": 1,
            "limit": 1,
            "complete": False,
            "incomplete_reason": "history_window_truncated",
        })
        self.assertIs(partial["complete"], False)
        self.assertEqual(partial["incomplete_reason"], "history_window_truncated")
        text = MCP_MODULE._text({"ok": True, "data": partial})
        self.assertIn("partial page", text)
        self.assertIn("history_window_truncated", text)

        whole = MCP_MODULE._project_audit({
            "events": [{"tool_name": "shell"}],
            "count": 1,
            "limit": 1,
            "complete": True,
        })
        self.assertIs(whole["complete"], True)
        self.assertNotIn("incomplete_reason", whole)
        self.assertNotIn("partial page", MCP_MODULE._text({"ok": True, "data": whole}))

        # An older proxy omits both keys, and they stay absent.
        legacy = MCP_MODULE._project_audit({"events": [], "count": 0, "limit": 10})
        self.assertNotIn("complete", legacy)
        self.assertNotIn("incomplete_reason", legacy)

        with self.assertRaises(MCP_MODULE.McpFailure):
            MCP_MODULE._project_audit({
                "events": [], "count": 0, "limit": 10, "complete": "false",
            })
        with self.assertRaises(MCP_MODULE.McpFailure):
            MCP_MODULE._project_audit({
                "events": [], "count": 0, "limit": 10,
                "complete": False, "incomplete_reason": "some_new_reason",
            })

    def test_audit_call_id_requires_string(self) -> None:
        legacy = MCP_MODULE._project_audit({
            "events": [{"tool_name": "shell"}],
            "count": 1,
            "limit": 1,
        })
        self.assertNotIn("call_id", legacy["events"][0])

        with self.assertRaises(MCP_MODULE.McpFailure):
            MCP_MODULE._project_audit({
                "events": [{"call_id": 123}],
                "count": 1,
                "limit": 1,
            })

    def test_provider_status_uses_one_total_deadline_for_both_gets(self) -> None:
        FixtureHandler.provider_mode = "slow"
        with tempfile.TemporaryDirectory() as directory:
            credential_file = Path(directory) / "admin-bearer"
            credential_file.write_text("ADMIN\n", encoding="utf-8")
            started = time.monotonic()
            responses = self.initialize(
                {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "modelwarden_provider_status", "arguments": {}}},
                env=self.env(
                    MODELWARDEN_ADMIN_BEARER_FILE=str(credential_file),
                    MODELWARDEN_MCP_CONNECT_TIMEOUT_SECONDS="0.20",
                    MODELWARDEN_MCP_REQUEST_TIMEOUT_SECONDS="0.20",
                    MODELWARDEN_MCP_TOOL_DEADLINE_SECONDS="0.15",
                ),
            )
        self.assertLess(time.monotonic() - started, 1.0)
        self.assertEqual(responses[1]["result"]["structuredContent"]["error"]["code"], "timeout")

    def test_provider_health_identity_projection_keeps_selected_variant_fields(self) -> None:
        FixtureHandler.provider_mode = "mixed_variants"
        with tempfile.TemporaryDirectory() as directory:
            credential_file = Path(directory) / "admin-bearer"
            credential_file.write_text("ADMIN\n", encoding="utf-8")
            responses = self.initialize(
                {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "modelwarden_provider_status", "arguments": {}}},
                env=self.env(MODELWARDEN_ADMIN_BEARER_FILE=str(credential_file)),
            )
        result = responses[1]["result"]
        self.assertFalse(result["isError"])
        health = result["structuredContent"]["data"]["provider_health"]
        self.assertEqual(health[0]["identity"], {"kind": "catalog", "provider_ref": "fixture"})
        self.assertEqual(
            health[1]["identity"],
            {"kind": "inline", "route_name": "inline-fixture", "index": 2},
        )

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
                # Includes fresh Python process startup; the broken behavior
                # takes >0.57 s for body and >1 s for headers.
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

    def test_bad_credential_role_configuration_is_rejected(self) -> None:
        responses = self.initialize(
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "modelwarden_health", "arguments": {}}},
            env=self.env(MODELWARDEN_CLIENT_API_KEY="SAME", MODELWARDEN_ADMIN_BEARER="SAME"),
        )
        self.assertEqual(responses[1]["result"]["structuredContent"]["error"]["code"], "configuration_error")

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

    def test_operator_session_refusal_is_named_and_keeps_the_http_status(self) -> None:
        for body in (
            {
                "status": "operator_session_required",
                "error": "This protected dashboard operation needs a signed-in dashboard session with password protection; an API token cannot perform it.",
            },
            {
                "code": "operator_session_required",
                "error": "Changing the dashboard password or protection needs a signed-in dashboard session. An API token cannot do it.",
            },
        ):
            with self.subTest(body=body):
                failure = MCP_MODULE._failure_from_http(403, body)
                self.assertEqual(failure.code, "operator_session_required")
                self.assertIn("signed in to the password-protected ModelWarden dashboard", failure.message)
                self.assertEqual(failure.details["status"], 403)

    def test_password_re_entry_refusal_is_named_not_a_bad_token(self) -> None:
        # Preserve both nested error and direct status response shapes.
        shapes = [
            (401, {"ok": False, "error": {"code": "bearer_refused", "message": "x", "status": 401}}),
            (428, {"ok": False, "error": {"code": "step_up_required", "message": "x", "status": 428}}),
            (401, {"status": "bearer_refused", "action": "delete_provider_items", "settings": ["model_aliases.fast"], "labels": ["Alias fast"]}),
            (428, {"status": "step_up_required", "action": "kill_switch", "settings": ["kill_switch"], "labels": ["Kill switch"]}),
        ]
        for status, body in shapes:
            with self.subTest(status=status, body=body):
                failure = MCP_MODULE._failure_from_http(status, body)
                self.assertEqual(failure.code, "password_reentry_required")
                self.assertIn("dashboard password", failure.message)
                self.assertIn("cannot do it", failure.message)
                self.assertEqual(failure.details["status"], status)
        # A plain 401 is still a bad token, and a plain 428 still a revision.
        self.assertEqual(MCP_MODULE._failure_from_http(401, {}).code, "auth_required")
        self.assertEqual(MCP_MODULE._failure_from_http(428, {}).code, "revision_required")

    def test_http_refusal_codes_pass_through_never_dropped(self) -> None:
        # Keep named update refusals and bounded server-supplied refusal codes.
        update = MCP_MODULE._failure_from_http(426, {"error": {"code": "update_required", "message": "x"}})
        self.assertEqual(update.code, "update_required")
        self.assertIn("must be updated", update.message)
        future = MCP_MODULE._failure_from_http(403, {"error": {"code": "brand_new_refusal"}})
        self.assertEqual(future.code, "brand_new_refusal")
        self.assertEqual(MCP_MODULE._failure_from_http(403, {"error": {"code": "Bad Code!"}}).code, "forbidden")
        # A 5xx stays generic even with a server-provided code.
        self.assertEqual(MCP_MODULE._failure_from_http(500, {"error": {"code": "server_failed"}}).code, "http_error")

    def test_public_schema_version_and_conservative_annotations(self) -> None:
        responses = self.initialize(
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
        )
        self.assertEqual(responses[0]["result"]["serverInfo"]["version"], "0.4.22")
        for entry in responses[1]["result"]["tools"]:
            self.assertFalse(entry["annotations"]["openWorldHint"])
            self.assertEqual(entry["annotations"]["idempotentHint"], not entry["annotations"]["destructiveHint"])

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
