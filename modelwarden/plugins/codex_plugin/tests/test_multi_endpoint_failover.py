#!/usr/bin/env python3
"""Unit and live 2-server HTTP tests for Codex plugin multi-endpoint failover,
15s cooldown cache (endpoint-health.json), auto-failback to #1, and
session_id-sticky load balancing."""

from __future__ import annotations

import json
import os
import stat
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

            def do_GET(self) -> None:  # noqa: N802
                headers = {k.lower(): v for k, v in self.headers.items()}
                proxy.requests.append({"method": "GET", "path": self.path, "headers": headers, "body": None})
                status, payload, content_type = handler_fn(self.path, headers, None, len(proxy.requests))
                data = payload.encode("utf-8") if isinstance(payload, str) else json.dumps(payload).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

        self.server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
        self.server.allow_reuse_address = True
        self.port = int(self.server.server_address[1])
        self.url = f"http://127.0.0.1:{self.port}"
        self._thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self._thread.start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self._thread.join(timeout=3)


class TestCodexMultiEndpointFailover(unittest.TestCase):
    def _write_hooks_state(self, home: Path, extra: dict[str, Any] | None = None) -> None:
        mw_dir = home / "modelwarden"
        mw_dir.mkdir(parents=True, exist_ok=True)
        doc: dict[str, Any] = {
            "schema_version": 1,
            "mode": "hooks",
            "base_url": "http://127.0.0.1:3758",
            "timeout_seconds": 30,
        }
        if extra:
            doc.update(extra)
        state_file = mw_dir / "hooks.json"
        state_file.write_text(json.dumps(doc), encoding="utf-8")
        if os.name != "nt":
            os.chmod(state_file, 0o600)

    def test_order_endpoints_priority_cooldown_failback_and_sticky(self) -> None:
        eps = [
            {"base_url": "http://127.0.0.1:4902", "priority": 2},
            {"base_url": "http://127.0.0.1:4901", "priority": 1},
            {"base_url": "http://127.0.0.1:4903", "priority": 3},
        ]
        ordered = hook.order_endpoints(eps, session_id="codex-1", health_state={"version": 1, "unhealthy": {}}, now_ms=1000)
        self.assertEqual([e["base_url"] for e in ordered], [
            "http://127.0.0.1:4901",
            "http://127.0.0.1:4902",
            "http://127.0.0.1:4903",
        ])

        health = {
            "version": 1,
            "unhealthy": {
                "http://127.0.0.1:4901": {"unhealthy_until_ms": 16_000},
                "http://127.0.0.1:9996": {"unhealthy_until_ms": 99_000},  # never injected
            },
        }
        cooling = hook.order_endpoints(eps, session_id="codex-1", health_state=health, now_ms=5_000)
        self.assertEqual([e["base_url"] for e in cooling], [
            "http://127.0.0.1:4902",
            "http://127.0.0.1:4903",
            "http://127.0.0.1:4901",
        ])

        failback = hook.order_endpoints(eps, session_id="codex-1", health_state=health, now_ms=16_000)
        self.assertEqual([e["base_url"] for e in failback], [
            "http://127.0.0.1:4901",
            "http://127.0.0.1:4902",
            "http://127.0.0.1:4903",
        ])

        # Equal-priority sticky FNV-1a determinism and distribution.
        tied = [
            {"base_url": "http://127.0.0.1:5301", "priority": 1},
            {"base_url": "http://127.0.0.1:5302", "priority": 1},
            {"base_url": "http://127.0.0.1:5303", "priority": 1},
        ]
        r1 = [e["base_url"] for e in hook.order_endpoints(tied, session_id="codex-sticky-1", now_ms=1000)]
        r2 = [e["base_url"] for e in hook.order_endpoints(tied, session_id="codex-sticky-1", now_ms=1000)]
        self.assertEqual(r1, r2)
        self.assertEqual(r1[0], tied[hook.fnv1a_32("codex-sticky-1") % 3]["base_url"])

        picks = {hook.order_endpoints(tied, session_id=f"codex-s-{i}", now_ms=1000)[0]["base_url"] for i in range(60)}
        self.assertEqual(len(picks), 3)

    def test_health_cache_security_invariants(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            disc = Path(td) / "client.json"
            env = {"MODELWARDEN_DISCOVERY_FILE": str(disc)}
            hpath = hook.endpoint_health_file_path(env)
            assert hpath is not None
            self.assertEqual(hpath, Path(td) / "endpoint-health.json")

            self.assertTrue(hook.mark_endpoint_unhealthy("http://127.0.0.1:4901/", env, now_ms=5_000, cooldown_ms=15_000))
            if os.name != "nt":
                self.assertEqual(stat.S_IMODE(os.stat(hpath).st_mode), 0o600)
            self.assertEqual(hook.read_endpoint_health(env)["unhealthy"]["http://127.0.0.1:4901"]["unhealthy_until_ms"], 20_000)

            self.assertTrue(hook.clear_endpoint_unhealthy("http://127.0.0.1:4901", env, now_ms=6_000))
            self.assertEqual(hook.read_endpoint_health(env), {"version": 1, "unhealthy": {}})

            # Corrupt JSON ignored gracefully.
            hpath.write_text("{corrupt", encoding="utf-8")
            self.assertEqual(hook.read_endpoint_health(env), {"version": 1, "unhealthy": {}})

            # Oversized (>16 KiB) ignored gracefully.
            hpath.write_text("x" * 20_000, encoding="utf-8")
            self.assertEqual(hook.read_endpoint_health(env), {"version": 1, "unhealthy": {}})

            if os.name != "nt":
                hook.write_endpoint_health(
                    {"version": 1, "unhealthy": {"http://127.0.0.1:4901": {"unhealthy_until_ms": 99_999}}},
                    env,
                )
                os.chmod(hpath, 0o644)
                self.assertEqual(hook.read_endpoint_health(env), {"version": 1, "unhealthy": {}})

                decoy = Path(td) / "decoy.json"
                decoy.write_text(json.dumps({"version": 1, "unhealthy": {"http://127.0.0.1:4901": {"unhealthy_until_ms": 99_999}}}), encoding="utf-8")
                os.chmod(decoy, 0o600)
                hpath.unlink()
                os.symlink(decoy, hpath)
                self.assertEqual(hook.read_endpoint_health(env), {"version": 1, "unhealthy": {}})
                self.assertFalse(hook.mark_endpoint_unhealthy("http://127.0.0.1:4902", env, now_ms=5_000))

    def test_multi_endpoint_resolution_sources(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            home = Path(td) / "codex-home"
            disc = Path(td) / "client.json"
            settings_file = Path(td) / "settings.json"
            key_file = Path(td) / "ep2.key"
            key_file.write_text("codex-ep2-key\n", encoding="utf-8")
            if os.name != "nt":
                os.chmod(key_file, 0o600)
            self._write_hooks_state(home)

            # 1. MODELWARDEN_URLS sequential vs sticky
            seq = hook.load_state({
                "CODEX_HOME": str(home),
                "MODELWARDEN_DISCOVERY_FILE": str(disc),
                "MODELWARDEN_URLS": "http://127.0.0.1:5001, http://127.0.0.1:5002",
            })
            assert seq is not None
            self.assertEqual([(e["base_url"], e["priority"]) for e in seq["endpoints"]], [
                ("http://127.0.0.1:5001", 1),
                ("http://127.0.0.1:5002", 2),
            ])

            sticky = hook.load_state({
                "CODEX_HOME": str(home),
                "MODELWARDEN_DISCOVERY_FILE": str(disc),
                "MODELWARDEN_URLS": "http://127.0.0.1:5001,http://127.0.0.1:5002",
                "MODELWARDEN_LOAD_BALANCE": "sticky",
            })
            assert sticky is not None
            self.assertEqual([(e["base_url"], e["priority"]) for e in sticky["endpoints"]], [
                ("http://127.0.0.1:5001", 1),
                ("http://127.0.0.1:5002", 1),
            ])

            # 2. Settings file endpoints with per-endpoint key inheritance
            settings_file.write_text(json.dumps({
                "api_key": "global-settings-key",
                "endpoints": [
                    {"baseUrl": "http://127.0.0.1:5011", "priority": 1},
                    {"baseUrl": "http://127.0.0.1:5012", "priority": 2, "apiKeyFile": str(key_file)},
                ],
            }), encoding="utf-8")
            if os.name != "nt":
                os.chmod(settings_file, 0o600)
            from_sf = hook.load_state({
                "CODEX_HOME": str(home),
                "MODELWARDEN_DISCOVERY_FILE": str(disc),
                "MODELWARDEN_SETTINGS_FILE": str(settings_file),
            })
            assert from_sf is not None
            self.assertEqual([(e["base_url"], e["priority"]) for e in from_sf["endpoints"]], [
                ("http://127.0.0.1:5011", 1),
                ("http://127.0.0.1:5012", 2),
            ])
            self.assertEqual(from_sf["endpoints"][0]["key_spec"], {"kind": "inline", "value": "global-settings-key"})
            self.assertEqual(from_sf["endpoints"][1]["key_spec"], {"kind": "file", "path": str(key_file)})

            # 3. client.json endpoints array (even with dead local pid when >=2 endpoints)
            self._write_hooks_state(home, {"base_url": ""})
            disc.write_text(json.dumps({
                "version": 1,
                "pid": 999999999,
                "endpoints": [
                    {"base_url": "http://127.0.0.1:5021", "priority": 1, "client_key": {"kind": "inline", "value": "dk1"}},
                    {"base_url": "http://127.0.0.1:5022", "priority": 2, "client_key": {"kind": "file", "path": str(key_file)}},
                ],
            }), encoding="utf-8")
            if os.name != "nt":
                os.chmod(disc, 0o600)
            from_disc = hook.load_state({
                "CODEX_HOME": str(home),
                "MODELWARDEN_DISCOVERY_FILE": str(disc),
            })
            assert from_disc is not None
            self.assertEqual([(e["base_url"], e["priority"]) for e in from_disc["endpoints"]], [
                ("http://127.0.0.1:5021", 1),
                ("http://127.0.0.1:5022", 2),
            ])

            # Invalid destination in MODELWARDEN_URLS is refused!
            with self.assertRaises(hook.HookFailure):
                hook.load_state({
                    "CODEX_HOME": str(home),
                    "MODELWARDEN_DISCOVERY_FILE": str(disc),
                    "MODELWARDEN_URLS": "ftp://evil.example.test:21,http://127.0.0.1:5002",
                })

    def test_failover_policy_non_failover_statuses_vs_gateway_503(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            home = Path(td) / "codex-home"
            disc = Path(td) / "client.json"
            self._write_hooks_state(home)
            primary_resp: dict[str, Any] = {"status": 401, "body": {"error": "unauthorized"}}

            s1 = _MockProxy(lambda _p, _h, _b, _n: (primary_resp["status"], primary_resp["body"], "application/json"))
            s2 = _MockProxy(lambda _p, _h, _b, _n: (200, {"decision": "none"}, "application/json"))
            try:
                env = {
                    "CODEX_HOME": str(home),
                    "MODELWARDEN_DISCOVERY_FILE": str(disc),
                    "MODELWARDEN_URLS": f"{s1.url},{s2.url}",
                }
                state = hook.load_state(env)
                assert state is not None

                for status in (400, 401, 403, 429):
                    primary_resp = {"status": status, "body": {"error": f"http-{status}"}}
                    got_status, _data, _ep = hook.request_with_failover(
                        state,
                        env,
                        "POST",
                        "/v1/hooks/tool-call",
                        body={"client": "codex", "session_id": "cx-pol"},
                        timeout=10.0,
                        session_id="cx-pol",
                    )
                    self.assertEqual(got_status, status)
                    self.assertEqual(len(s2.requests), 0, f"HTTP {status} must not fail over to #2")

                # 503 gateway error without MW JSON body DOES fail over to #2.
                primary_resp = {"status": 503, "body": "<html>503 Service Unavailable</html>"}
                got_status, got_data, _ep = hook.request_with_failover(
                    state,
                    env,
                    "POST",
                    "/v1/hooks/tool-call",
                    body={"client": "codex", "session_id": "cx-pol"},
                    timeout=10.0,
                    session_id="cx-pol",
                )
                self.assertEqual(got_status, 200)
                self.assertEqual(json.loads(got_data.decode("utf-8"))["decision"], "none")
                self.assertEqual(len(s2.requests), 1)
                self.assertIn(s1.url, hook.read_endpoint_health(env)["unhealthy"])
            finally:
                s1.close()
                s2.close()

    def test_live_2_server_failover_cooldown_and_auto_failback(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            home = Path(td) / "codex-home"
            disc = Path(td) / "client.json"
            self._write_hooks_state(home)

            s1: _MockProxy | None = _MockProxy(lambda _p, _h, _b, _n: (200, {"decision": "deny", "reason": "codex-primary-1"}, "application/json"))
            s1_port = s1.port
            s1_url = s1.url
            s2 = _MockProxy(lambda _p, _h, _b, _n: (200, {"decision": "deny", "reason": "codex-secondary-2"}, "application/json"))

            env = {
                "CODEX_HOME": str(home),
                "MODELWARDEN_DISCOVERY_FILE": str(disc),
                "MODELWARDEN_URLS": f"{s1_url},{s2.url}",
                "MODELWARDEN_CONNECT_TIMEOUT_MS": "500",
                "MODELWARDEN_FAILOVER_COOLDOWN_MS": "15000",
            }
            payload_raw = json.dumps({
                "hook_event_name": "PreToolUse",
                "session_id": "codex-live-failover",
                "tool_name": "Bash",
                "tool_input": {"command": "echo hi"},
                "cwd": td,
            })

            try:
                # 1. Primary #1 serves.
                state = hook.load_state(env)
                assert state is not None
                out1 = hook.pre_tool_use(payload_raw, env, state=state)
                self.assertIn("codex-primary-1", json.dumps(out1))
                self.assertEqual(len(s1.requests), 1)
                self.assertEqual(len(s2.requests), 0)

                # 2. Shut down #1 -> fails over to #2 in < 2s and writes 0600 endpoint-health.json.
                s1.close()
                s1 = None
                t0 = time.monotonic()
                out2 = hook.pre_tool_use(payload_raw, env, state=state)
                elapsed = time.monotonic() - t0
                self.assertIn("codex-secondary-2", json.dumps(out2))
                self.assertLess(elapsed, 2.0, f"failover took {elapsed:.3f}s, expected < 2s")
                self.assertEqual(len(s2.requests), 1)

                hpath = hook.endpoint_health_file_path(env)
                assert hpath is not None
                self.assertTrue(hpath.exists())
                if os.name != "nt":
                    self.assertEqual(stat.S_IMODE(os.stat(hpath).st_mode), 0o600)
                self.assertGreater(
                    hook.read_endpoint_health(env)["unhealthy"][s1_url]["unhealthy_until_ms"],
                    int(time.time() * 1000),
                )

                # 3. Restart #1 during cooldown -> skips #1, hits #2.
                s1 = _MockProxy(
                    lambda _p, _h, _b, _n: (200, {"decision": "deny", "reason": "codex-primary-1-back"}, "application/json"),
                    port=s1_port,
                )
                out3 = hook.pre_tool_use(payload_raw, env, state=state)
                self.assertIn("codex-secondary-2", json.dumps(out3))
                self.assertEqual(len(s1.requests), 0)
                self.assertEqual(len(s2.requests), 2)

                # 4. Expire cooldown -> snaps back to #1 and clears cooldown!
                hpath.write_text(
                    json.dumps({"version": 1, "unhealthy": {s1_url: {"unhealthy_until_ms": int(time.time() * 1000) - 100}}}),
                    encoding="utf-8",
                )
                if os.name != "nt":
                    os.chmod(hpath, 0o600)
                out4 = hook.pre_tool_use(payload_raw, env, state=state)
                self.assertIn("codex-primary-1-back", json.dumps(out4))
                self.assertEqual(len(s1.requests), 1)
                self.assertNotIn(s1_url, hook.read_endpoint_health(env)["unhealthy"])
            finally:
                if s1 is not None:
                    s1.close()
                s2.close()

    def test_connect_timeout_does_not_shorten_post_connect_response_timeout(self) -> None:
        def slow_handler(_p: str, _h: dict[str, str], _b: Any, _n: int) -> tuple[int, dict[str, str], str]:
            time.sleep(0.25)
            return 200, {"decision": "none"}, "application/json"

        with tempfile.TemporaryDirectory() as td:
            home = Path(td) / "codex-home"
            disc = Path(td) / "client.json"
            self._write_hooks_state(home)
            slow = _MockProxy(slow_handler)
            try:
                env = {
                    "CODEX_HOME": str(home),
                    "MODELWARDEN_DISCOVERY_FILE": str(disc),
                    "MODELWARDEN_URL": slow.url,
                    "MODELWARDEN_CONNECT_TIMEOUT_MS": "80",
                }
                state = hook.load_state(env)
                assert state is not None
                got_status, got_data, _ep = hook.request_with_failover(
                    state,
                    env,
                    "POST",
                    "/v1/hooks/tool-call",
                    body={"client": "codex", "session_id": "cx-slow"},
                    timeout=5.0,
                    session_id="cx-slow",
                )
                self.assertEqual(got_status, 200)
                self.assertEqual(json.loads(got_data.decode("utf-8"))["decision"], "none")
            finally:
                slow.close()


if __name__ == "__main__":
    unittest.main()
