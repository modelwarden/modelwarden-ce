#!/usr/bin/env python3
"""Stdio and loopback HTTP tests for the harness-agnostic ModelWarden admin MCP server."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit


MODELWARDEN_DIR = Path(__file__).resolve().parents[3]
AGY_SCRIPT = MODELWARDEN_DIR / "plugins" / "agy_plugin" / "modelwarden-agy" / "scripts" / "modelwarden_admin_mcp.py"
CC_SCRIPT = MODELWARDEN_DIR / "plugins" / "claude_code_plugin" / "modelwarden-cc" / "scripts" / "modelwarden_admin_mcp.py"
ZCODE_SCRIPT = MODELWARDEN_DIR / "plugins" / "zcode_plugin" / "modelwarden-zcode" / "scripts" / "modelwarden_admin_mcp.py"


class HarnessGateFixture(BaseHTTPRequestHandler):
    allowed_harnesses: set[str] = {"antigravity"}
    seen_headers: list[tuple[str, str | None, str | None]] = []
    revision = "a" * 64

    def log_message(self, *_args: object) -> None:
        return

    def _send(self, status: int, body: object) -> None:
        raw = json.dumps(body).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _check_admin_and_harness(self) -> bool:
        auth = self.headers.get("Authorization")
        harness = self.headers.get("X-ModelWarden-Mcp-Harness")
        type(self).seen_headers.append((urlsplit(self.path).path, auth, harness))
        if auth != "Bearer ADMIN_TOKEN":
            self._send(401, {"ok": False, "error": {"code": "authentication_required", "status": 401}})
            return False
        if harness not in type(self).allowed_harnesses:
            self._send(
                403,
                {
                    "ok": False,
                    "error": {
                        "code": "mcp_harness_disabled",
                        "harness": harness or "unknown",
                        "message": f"In-harness admin MCP access is disabled for harness '{harness}'.",
                        "status": 403,
                    },
                },
            )
            return False
        return True

    @classmethod
    def snapshot(cls) -> dict[str, object]:
        return {
            "revision": cls.revision,
            "entitlements": {
                "tier": "professional",
                "purchase_type": "subscription",
                "active_features": ["provider_routing", "advanced_dashboard"],
                "licensed_features": ["provider_routing", "advanced_dashboard"],
                "grace_state": "active",
                "time_guard_state": "valid",
                "enforcement_reason": None,
            },
            "provider_refs": ["ref-a"],
            "routes": [
                {
                    "name": "general",
                    "bindings": [{"provider_ref": "ref-a", "priority": 0, "status": "configured", "auth_status": "server_managed"}],
                }
            ],
            "aliases": {"default": "general"},
            "policy": {
                "heuristics": {"unjudged_flag_action": "ask", "pattern_tiers": {"shell": "judge"}},
                "judge": {
                    "on_error": "deny",
                    "timeout_ms": 1000,
                    "max_retries": 2,
                    "retry_on_rate_limit": True,
                    "review_policy": "flagged_only",
                    "smart_mode": False,
                    "context_messages": 4,
                    "context_token_budget": 1000,
                    "script_inspection_lines": 20,
                    "include_tool_args": True,
                    "tool_part_truncation": 512,
                    "self_consistency": False,
                    "self_consistency_retries": 0,
                    "confidence_rethreshold": 0.5,
                    "max_tokens": 256,
                    "log_prompts": False,
                    "managed": None,
                    "provider_chain": [{"index": 0, "kind": "provider_ref", "provider_ref": "ref-a"}],
                },
            },
            "credentials": {
                "revision": cls.revision,
                "provider_revision": "b" * 64,
                "accounts": [],
            },
            "health": {"generation": 1, "entries": []},
        }

    def do_GET(self) -> None:  # noqa: N802
        path = urlsplit(self.path).path
        if path == "/health":
            self._send(200, {"status": "ok"})
            return
        if path == "/admin/api/v1/management/snapshot":
            if not self._check_admin_and_harness():
                return
            self._send(200, type(self).snapshot())
            return
        self._send(404, {"ok": False, "error": {"code": "not_found", "status": 404}})

    def do_POST(self) -> None:  # noqa: N802
        path = urlsplit(self.path).path
        length = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(length) or b"{}")
        if not self._check_admin_and_harness():
            return
        if path == "/admin/api/v1/management/preview":
            digest = hashlib.sha256(
                json.dumps(body["payload"], ensure_ascii=True, separators=(",", ":")).encode("utf-8")
            ).hexdigest()
            self._send(
                200,
                {
                    "ok": True,
                    "operation": body["operation"],
                    "action_id": "action-agy-1",
                    "requires_confirmation": True,
                    "confirmation_id": "confirm-agy-1234567890",
                    "payload_digest": digest,
                    "revision": type(self).revision,
                    "expires_at": int(time.time()) + 60,
                    "changes": [{"path": "aliases.fast", "before": None, "after": "general"}],
                    "warnings": [],
                    "entitlement": {"feature": "provider_routing", "state": "enabled"},
                },
            )
            return
        if path == "/admin/api/v1/management/apply":
            before = type(self).revision
            type(self).revision = "c" * 64
            snap = type(self).snapshot()
            snap["aliases"]["fast"] = "general"
            self._send(
                200,
                {
                    "ok": True,
                    "action_id": "action-agy-1",
                    "operation_result": None,
                    "snapshot": snap,
                    "receipt": {
                        "action_id": "action-agy-1",
                        "operation": body["operation"],
                        "result": "applied",
                        "actor": {"kind": "admin_bearer"},
                        "before_revision": before,
                        "after_revision": type(self).revision,
                        "audit_event_id": "action-agy-1",
                        "persistence": "committed",
                        "runtime": "applied",
                        "restart_required": False,
                        "timestamp": int(time.time()),
                    },
                },
            )
            return
        self._send(404, {"ok": False, "error": {"code": "not_found", "status": 404}})


class StandaloneAdminMcpTests(unittest.TestCase):
    server: ThreadingHTTPServer
    thread: threading.Thread
    base_url: str

    @classmethod
    def setUpClass(cls) -> None:
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), HarnessGateFixture)
        cls.base_url = f"http://127.0.0.1:{cls.server.server_address[1]}"
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self) -> None:
        HarnessGateFixture.allowed_harnesses = {"antigravity"}
        HarnessGateFixture.seen_headers.clear()
        HarnessGateFixture.revision = "a" * 64

    def _run_session(self, messages: list[dict[str, object]], *, args: list[str] | None = None, env_extra: dict[str, str] | None = None) -> list[dict[str, object]]:
        env = {
            "PATH": os.environ.get("PATH", ""),
            "MODELWARDEN_BASE_URL": self.base_url,
            "PYTHONDONTWRITEBYTECODE": "1",
        }
        if env_extra:
            env.update(env_extra)
        cmd = [sys.executable, "-B", str(AGY_SCRIPT)] + (args or [])
        payload = "\n".join(json.dumps(m) for m in [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-11-25"}},
            *messages,
        ]) + "\n"
        proc = subprocess.run(cmd, input=payload.encode("utf-8"), capture_output=True, env=env, timeout=15, check=True)
        self.assertEqual(proc.stderr, b"")
        return [json.loads(line) for line in proc.stdout.decode("utf-8").splitlines() if line.strip()]

    def test_bundled_scripts_are_byte_identical_and_manifests_match(self) -> None:
        agy_bytes = AGY_SCRIPT.read_bytes()
        self.assertEqual(agy_bytes, CC_SCRIPT.read_bytes())
        self.assertEqual(agy_bytes, ZCODE_SCRIPT.read_bytes())

        agy_cfg = json.loads((MODELWARDEN_DIR / "plugins/agy_plugin/modelwarden-agy/mcp_config.json").read_text())
        self.assertEqual(agy_cfg["mcpServers"]["modelwarden-admin"]["args"], ["./scripts/modelwarden_admin_mcp.py", "--harness", "antigravity"])

        cc_cfg = json.loads((MODELWARDEN_DIR / "plugins/claude_code_plugin/modelwarden-cc/.mcp.json").read_text())
        self.assertEqual(cc_cfg["mcpServers"]["modelwarden-admin"]["args"], ["${CLAUDE_PLUGIN_ROOT}/scripts/modelwarden_admin_mcp.py", "--harness", "claude-code"])

        zcode_cfg = json.loads((MODELWARDEN_DIR / "plugins/zcode_plugin/modelwarden-zcode/.mcp.json").read_text())
        self.assertEqual(zcode_cfg["mcpServers"]["modelwarden-admin"]["args"], ["${ZCODE_PLUGIN_ROOT}/scripts/modelwarden_admin_mcp.py", "--harness", "zcode"])

    def test_exposes_only_harness_agnostic_tools(self) -> None:
        responses = self._run_session([
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
        ], args=["--harness", "antigravity"])
        self.assertEqual(responses[0]["result"]["serverInfo"]["name"], "modelwarden-admin")
        tool_names = [t["name"] for t in responses[1]["result"]["tools"]]
        self.assertEqual(len(tool_names), 19)
        self.assertIn("modelwarden_admin_snapshot", tool_names)
        self.assertIn("modelwarden_admin_judge_settings_apply", tool_names)
        self.assertFalse(any(name.startswith("modelwarden_codex_") for name in tool_names))

    def test_enabled_harness_succeeds_and_disabled_harness_surfaces_403_code(self) -> None:
        # Enabled harness (--harness antigravity) gets snapshot + two-step preview/apply.
        responses = self._run_session(
            [
                {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "modelwarden_admin_snapshot", "arguments": {}}},
                {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {
                    "name": "modelwarden_admin_alias_apply",
                    "arguments": {"operation": "set", "alias": "fast", "target": "general", "expected_revision": "a" * 64},
                }},
            ],
            args=["--harness", "antigravity"],
            env_extra={"MODELWARDEN_ADMIN_BEARER": "ADMIN_TOKEN"},
        )
        self.assertTrue(responses[1]["result"]["structuredContent"]["ok"])
        preview = responses[2]["result"]["structuredContent"]
        self.assertTrue(preview["ok"])
        self.assertEqual(preview["mode"], "preview")
        self.assertTrue(all(h == "antigravity" for _, _, h in HarnessGateFixture.seen_headers))

        # Disabled harness (--harness claude-code) gets crisp mcp_harness_disabled error.
        HarnessGateFixture.seen_headers.clear()
        responses = self._run_session(
            [{"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "modelwarden_admin_snapshot", "arguments": {}}}],
            args=["--harness", "claude-code"],
            env_extra={"MODELWARDEN_ADMIN_BEARER": "ADMIN_TOKEN"},
        )
        self.assertTrue(responses[1]["result"]["isError"])
        err = responses[1]["result"]["structuredContent"]["error"]
        self.assertEqual(err["code"], "mcp_harness_disabled")
        self.assertEqual(err["harness"], "claude-code")
        self.assertEqual(HarnessGateFixture.seen_headers[0][2], "claude-code")

        # Omitting --harness and MODELWARDEN_MCP_HARNESS sends 'unknown' (fails closed, never spoofs codex).
        HarnessGateFixture.seen_headers.clear()
        responses = self._run_session(
            [{"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "modelwarden_admin_snapshot", "arguments": {}}}],
            args=[],
            env_extra={"MODELWARDEN_ADMIN_BEARER": "ADMIN_TOKEN"},
        )
        self.assertTrue(responses[1]["result"]["isError"])
        self.assertEqual(HarnessGateFixture.seen_headers[0][2], "unknown")

        # Missing admin bearer fails locally before hitting the proxy.
        HarnessGateFixture.seen_headers.clear()
        responses = self._run_session(
            [{"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "modelwarden_admin_snapshot", "arguments": {}}}],
            args=["--harness", "antigravity"],
            env_extra={},
        )
        self.assertEqual(responses[1]["result"]["structuredContent"]["error"]["code"], "auth_required")
        self.assertEqual(HarnessGateFixture.seen_headers, [])


if __name__ == "__main__":
    unittest.main()
