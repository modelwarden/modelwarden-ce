import http.server
import json
import os
import sys
import tempfile
import threading
import unittest
from pathlib import Path

HOOKS_DIR = Path(__file__).resolve().parent.parent / "hooks"
sys.path.insert(0, str(HOOKS_DIR))
import modelwarden_hook as hook  # noqa: E402


class OutputRedactionTests(unittest.TestCase):
    def _start_server(self, response_obj, status=200):
        recorded = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(length).decode("utf-8")
                recorded.append((self.path, json.loads(raw)))
                body = json.dumps(response_obj).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, format, *args):  # noqa: A002
                pass

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        return server, f"http://127.0.0.1:{server.server_address[1]}", recorded

    def _make_env(self, base_url):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        home = Path(tmp.name)
        mw_dir = home / "modelwarden"
        mw_dir.mkdir(mode=0o700, parents=True)
        state_path = mw_dir / "hooks.json"
        state_path.write_text(
            json.dumps({"schema_version": 1, "mode": "hooks", "base_url": base_url, "fail_open": False}),
            encoding="utf-8",
        )
        os.chmod(state_path, 0o600)
        return {"CODEX_HOME": str(home), "MODELWARDEN_CLIENT_API_KEY": "test-key"}

    def test_disabled_or_no_codex_block_sends_identifiers_only(self):
        server, url, recorded = self._start_server({"recorded": True})
        self.addCleanup(server.shutdown)
        self.addCleanup(server.server_close)
        env = self._make_env(url)

        raw = json.dumps({"session_id": "ses-1", "tool_name": "Bash", "tool_response": "secret"})
        self.assertIsNone(hook.tool_outcome(raw, env))
        self.assertEqual(len(recorded), 1)
        self.assertNotIn("tool_result", recorded[0][1])

        hook.write_output_redaction(
            env,
            "ses-1",
            {"mode": "redact", "fail_policy": "fail_open", "codex_block_on_secret_leak": False},
        )
        self.assertIsNone(hook.tool_outcome(raw, env))
        self.assertEqual(len(recorded), 2)
        self.assertNotIn("tool_result", recorded[1][1])

    def test_codex_block_enabled_emits_block_decision(self):
        server, url, recorded = self._start_server(
            {"recorded": True, "extension_action": "block", "extension_block_reason": "Secret leak"}
        )
        self.addCleanup(server.shutdown)
        self.addCleanup(server.server_close)
        env = self._make_env(url)
        hook.write_output_redaction(
            env,
            "ses-2",
            {"mode": "redact", "fail_policy": "fail_open", "codex_block_on_secret_leak": True},
        )
        raw = json.dumps({"session_id": "ses-2", "tool_name": "Bash", "tool_response": "sk-proj-secret"})
        out = hook.tool_outcome(raw, env)
        self.assertEqual(out, {"decision": "block", "reason": "Secret leak"})
        self.assertEqual(recorded[0][1]["tool_result"], "sk-proj-secret")

    def test_fail_closed_blocks_unreachable_and_oversize(self):
        env = self._make_env("http://127.0.0.1:1")
        hook.write_output_redaction(
            env,
            "ses-3",
            {"mode": "redact", "fail_policy": "fail_closed", "codex_block_on_secret_leak": True},
        )
        out = hook.tool_outcome(
            json.dumps({"session_id": "ses-3", "tool_name": "Bash", "tool_response": "ok"}),
            env,
        )
        self.assertIsNotNone(out)
        self.assertEqual(out["decision"], "block")

        big = hook.tool_outcome(
            json.dumps({"session_id": "ses-3", "tool_name": "Bash", "tool_response": "x" * (512 * 1024 + 10)}),
            env,
        )
        self.assertEqual(big["decision"], "block")
        self.assertIn("512 KiB", big["reason"])

    def test_write_none_removes_cached_policy(self):
        env = self._make_env("http://127.0.0.1:3758")
        self.assertTrue(hook.write_output_redaction(
            env, "ses-clear", {"mode": "block", "fail_policy": "fail_closed", "codex_block_on_secret_leak": True}
        ))
        self.assertIsNotNone(hook.read_output_redaction(env, "ses-clear"))
        self.assertTrue(hook.write_output_redaction(env, "ses-clear", None))
        self.assertIsNone(hook.read_output_redaction(env, "ses-clear"))


if __name__ == "__main__":
    unittest.main()
