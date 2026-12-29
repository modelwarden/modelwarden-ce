#!/usr/bin/env python3
"""Offline tests for the owner's session modes in the Codex plugin (plan
session-modes.md rev 4): the UserPromptSubmit line that switches a session, the
Ed25519 check, and the Offline check that makes every hook act as if ModelWarden
were not installed. Everything runs against disposable directories and a loopback
stand-in; no real Codex or proxy is started."""

from __future__ import annotations

import io
import json
import os
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

PLUGIN_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PLUGIN_DIR / "hooks"))

import modelwarden_hook as hook  # noqa: E402

try:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
except ImportError:  # pragma: no cover - the signing side of the fixtures needs it
    Ed25519PrivateKey = None

SESSION = "01a11270-8705-7351-ac35-4aa8ef1b6b87"
KEY = "modes-fixture-client-key-never-printed"

# RFC 8032 section 7.1, test 1 (empty message).
RFC_PUBLIC = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
RFC_SIGNATURE = bytes.fromhex(
    "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
)


def write_private(path: Path, text: str, mode: int = 0o600) -> None:
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(descriptor, "w") as handle:
        handle.write(text)
    os.chmod(path, mode)


class Proxy:
    """Loopback ModelWarden stand-in recording requests."""

    def __init__(self, answer: dict) -> None:
        self.requests: list[dict] = []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_args):
                pass

            def do_GET(self):
                if self.path == "/health":
                    raw = json.dumps({"status": "ok"}).encode()
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)
                    return
                self.send_response(404)
                self.end_headers()

            def do_POST(self):
                body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
                outer.requests.append({"path": self.path, "body": json.loads(body) if body else None})
                raw = json.dumps(answer).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


class Fixture:
    """A disposable CODEX_HOME with hooks-mode state, and a ledger directory."""

    def __init__(self, test: unittest.TestCase, base_url: str = "http://127.0.0.1:9") -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="mw-modes-")
        test.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name)
        self.home = root / ".codex"
        (self.home / "modelwarden").mkdir(parents=True, mode=0o700)
        state = {"schema_version": 1, "mode": "hooks", "base_url": base_url, "fail_open": False, "trusted_hooks": []}
        write_private(self.home / "modelwarden" / "hooks.json", json.dumps(state))
        self.ledger = root / "mw-config"
        self.ledger.mkdir(mode=0o700)

    def env(self) -> dict[str, str]:
        return {
            "CODEX_HOME": str(self.home),
            "HOME": str(self.home.parent),
            "MODELWARDEN_DISCOVERY_FILE": str(self.ledger / "client.json"),
            "MODELWARDEN_CLIENT_API_KEY": KEY,
        }

    def write_ledger(self, entries: list[dict], *, sign: bool = True, other_key: bool = False) -> None:
        private = Ed25519PrivateKey.generate()
        public = private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        if other_key:
            public = Ed25519PrivateKey.generate().public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        write_private(
            self.ledger / "session-mode-policy.json",
            json.dumps({"version": 1, "signed": True, "public_key": public.hex(), "max_duration_secs": 86400}),
        )
        signed = []
        for entry in entries:
            message = (
                f"mw-session-mode-v1\n{entry['harness']}\n{entry['session_id']}\n{entry['mode']}\n"
                f"{entry['expires_at']}\n{entry['grant_id']}"
            )
            item = dict(entry)
            if sign:
                item["signature"] = private.sign(message.encode()).hex()
            signed.append(item)
        write_private(self.ledger / "session-modes.json", json.dumps({"version": 1, "entries": signed}))


def entry(**overrides) -> dict:
    now = int(time.time())
    value = {
        "harness": "codex",
        "session_id": SESSION,
        "mode": "offline",
        "started_at": now,
        "expires_at": now + 3600,
        "grant_id": "grant-1",
        "origin": "user_prompt_submit",
    }
    value.update(overrides)
    return value


class Ed25519Tests(unittest.TestCase):
    def test_reference_verifier_matches_rfc_8032_test_1(self):
        self.assertTrue(hook._ed25519_verify_reference(RFC_PUBLIC, b"", RFC_SIGNATURE))
        self.assertFalse(hook._ed25519_verify_reference(RFC_PUBLIC, b"x", RFC_SIGNATURE))
        broken = bytearray(RFC_SIGNATURE)
        broken[0] ^= 1
        self.assertFalse(hook._ed25519_verify_reference(RFC_PUBLIC, b"", bytes(broken)))

    @unittest.skipIf(Ed25519PrivateKey is None, "cryptography is not installed")
    def test_reference_verifier_agrees_with_cryptography(self):
        private = Ed25519PrivateKey.generate()
        public = private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        message = b"mw-session-mode-v1\ncodex\nsession\noffline\n1\ngrant"
        signature = private.sign(message)
        self.assertTrue(hook._ed25519_verify_reference(public, message, signature))
        self.assertTrue(hook.ed25519_verify(public, message, signature))
        self.assertFalse(hook._ed25519_verify_reference(public, message + b"!", signature))


@unittest.skipIf(Ed25519PrivateKey is None, "cryptography is not installed")
class OfflineModeTests(unittest.TestCase):
    def test_a_signed_unexpired_offline_entry_counts(self):
        fixture = Fixture(self)
        fixture.write_ledger([entry()])
        self.assertEqual(hook.offline_mode("codex", SESSION, fixture.env())["grant_id"], "grant-1")

    def test_anything_else_means_a_normal_check(self):
        now = int(time.time())
        for name, entries, options in [
            ("another session", [entry(session_id="other")], {}),
            ("another harness", [entry(harness="claude-code")], {}),
            ("audit, not offline", [entry(mode="audit")], {}),
            ("expired", [entry(expires_at=now - 1)], {}),
            ("unsigned", [entry()], {"sign": False}),
            ("another key", [entry()], {"other_key": True}),
        ]:
            fixture = Fixture(self)
            fixture.write_ledger(entries, **options)
            self.assertIsNone(hook.offline_mode("codex", SESSION, fixture.env()), name)
        fixture = Fixture(self)
        fixture.write_ledger([entry()])
        ledger = json.loads((fixture.ledger / "session-modes.json").read_text())
        ledger["entries"][0]["expires_at"] += 86400
        write_private(fixture.ledger / "session-modes.json", json.dumps(ledger))
        self.assertIsNone(hook.offline_mode("codex", SESSION, fixture.env()), "tampered")
        fixture = Fixture(self)
        fixture.write_ledger([entry()])
        os.chmod(fixture.ledger / "session-modes.json", 0o644)
        self.assertIsNone(hook.offline_mode("codex", SESSION, fixture.env()), "readable by others")
        self.assertIsNone(hook.offline_mode("codex", SESSION, Fixture(self).env()), "no ledger")

    def test_the_tool_call_hook_asks_nothing_in_offline_mode(self):
        proxy = Proxy({"decision": "deny", "reason": "modes-fixture deny"})
        self.addCleanup(proxy.close)
        fixture = Fixture(self, proxy.url)
        fixture.write_ledger([entry()])
        call = {"session_id": SESSION, "tool_name": "Bash", "tool_input": {"command": "echo modes-marker"}}
        self.assertIsNone(hook.pre_tool_use(json.dumps(call), fixture.env()))
        self.assertEqual(proxy.requests, [])
        # Another session is checked as usual.
        other = dict(call, session_id="another-thread")
        self.assertIsNotNone(hook.pre_tool_use(json.dumps(other), fixture.env()))
        self.assertEqual(len(proxy.requests), 1)


class PromptLineTests(unittest.TestCase):
    def test_a_mode_line_is_posted_and_the_prompt_blocked(self):
        proxy = Proxy({"ok": True, "mode": "audit", "message": "ModelWarden Audit mode is on (modes fixture)."})
        self.addCleanup(proxy.close)
        fixture = Fixture(self, proxy.url)
        prompt = {"session_id": SESSION, "hook_event_name": "UserPromptSubmit", "prompt": "modelwarden: audit 30m"}
        output = hook.user_prompt_submit(json.dumps(prompt), fixture.env())
        self.assertEqual(output["decision"], "block")
        self.assertIn("Audit mode is on", output["reason"])
        self.assertEqual(proxy.requests[0]["path"], "/v1/hooks/session-mode")
        self.assertEqual(
            proxy.requests[0]["body"],
            {"client": "codex", "session_id": SESSION, "mode": "audit", "origin": "user_prompt_submit", "duration_secs": 1800},
        )
        # Ordinary prompts, and lines that only mention the command, pass unchanged.
        for text in ["please explain modelwarden: audit mode", "run the tests", "modelwardenx: audit"]:
            self.assertIsNone(hook.user_prompt_submit(json.dumps(dict(prompt, prompt=text)), fixture.env()), text)
        # Multi-day and forever durations are forwarded; bad durations change nothing and ask no proxy.
        for line, expected in [
            ("modelwarden: offline 48h", 172_800),
            ("modelwarden: audit 7d", 604_800),
            ("modelwarden: heuristics-only forever", 31_536_000_000),
        ]:
            out = hook.user_prompt_submit(json.dumps(dict(prompt, prompt=line)), fixture.env())
            self.assertEqual(out["decision"], "block", line)
            self.assertEqual(proxy.requests[-1]["body"]["duration_secs"], expected, line)
        before_bad = len(proxy.requests)
        for bad_line, err_frag in [
            ("modelwarden: offline soon", "not a duration"),
            ("modelwarden: offline 0m", "at least 1 minute"),
            ("modelwarden: offline 99999999h", "too large"),
        ]:
            bad = hook.user_prompt_submit(json.dumps(dict(prompt, prompt=bad_line)), fixture.env())
            self.assertIn(err_frag, bad["reason"], bad_line)
        self.assertEqual(len(proxy.requests), before_bad)

    def test_a_heuristics_only_line_posts_the_mode_id(self):
        # Owner 2026-10-19: hard rules still block, the judge is off.
        proxy = Proxy({"ok": True, "mode": "heuristics_only", "message": "ModelWarden Heuristics-only mode is on (modes fixture)."})
        self.addCleanup(proxy.close)
        fixture = Fixture(self, proxy.url)
        for line, secs in [("modelwarden: heuristics-only 8h", 28800), ("MODELWARDEN: Heuristics_Only", 7200)]:
            prompt = {"session_id": SESSION, "hook_event_name": "UserPromptSubmit", "prompt": line}
            output = hook.user_prompt_submit(json.dumps(prompt), fixture.env())
            self.assertEqual(output["decision"], "block", line)
            self.assertIn("Heuristics-only mode is on", output["reason"])
            self.assertEqual(
                proxy.requests[-1]["body"],
                {"client": "codex", "session_id": SESSION, "mode": "heuristics_only", "origin": "user_prompt_submit", "duration_secs": secs},
            )
        before = len(proxy.requests)
        for text in ["modelwarden: heuristics", "explain modelwarden: heuristics-only"]:
            self.assertIsNone(hook.user_prompt_submit(json.dumps({"session_id": SESSION, "prompt": text}), fixture.env()), text)
        # As with `audit-report`, a longer word is the command with a bad duration.
        bad = hook.user_prompt_submit(json.dumps({"session_id": SESSION, "prompt": "modelwarden: heuristics-only-report"}), fixture.env())
        self.assertIn("not a duration", bad["reason"])
        self.assertEqual(len(proxy.requests), before)

    def test_a_subagent_prompt_never_switches(self):
        proxy = Proxy({"ok": True, "mode": "offline", "message": "modes fixture"})
        self.addCleanup(proxy.close)
        fixture = Fixture(self, proxy.url)
        prompt = {"session_id": SESSION, "prompt": "modelwarden: offline 2h", "agent_id": "agent-1", "agent_type": "worker"}
        output = hook.user_prompt_submit(json.dumps(prompt), fixture.env())
        self.assertEqual(output["decision"], "block")
        self.assertIn("subagent", output["reason"])
        self.assertEqual(proxy.requests, [])

    def test_an_unreachable_proxy_is_reported(self):
        fixture = Fixture(self, "http://127.0.0.1:9")
        prompt = {"session_id": SESSION, "prompt": "modelwarden: on"}
        output = hook.user_prompt_submit(json.dumps(prompt), fixture.env())
        self.assertEqual(output["decision"], "block")
        self.assertIn("could not be reached", output["reason"])

    def test_main_writes_the_block(self):
        proxy = Proxy({"ok": True, "ended": True, "message": "ModelWarden is back to normal for this session."})
        self.addCleanup(proxy.close)
        fixture = Fixture(self, proxy.url)
        stdout = io.StringIO()
        hook.main(
            ["user-prompt-submit"],
            stdin=io.StringIO(json.dumps({"session_id": SESSION, "prompt": "modelwarden: on"})),
            stdout=stdout,
            env=fixture.env(),
        )
        self.assertEqual(json.loads(stdout.getvalue())["decision"], "block")

    def test_slash_commands_and_status(self):
        proxy = Proxy({"ok": True, "mode": "audit", "message": "Audit mode on"})
        self.addCleanup(proxy.close)
        fixture = Fixture(self, proxy.url)
        status_out = hook.user_prompt_submit(json.dumps({"session_id": SESSION, "prompt": "/modelwarden-status"}), fixture.env())
        self.assertEqual(status_out["decision"], "block")
        self.assertIn("ModelWarden status", status_out["reason"])
        self.assertIn("proxy: answers", status_out["reason"])
        self.assertIn("/admin/judge", status_out["reason"])
        self.assertNotIn(KEY, status_out["reason"])
        bad_status = hook.user_prompt_submit(json.dumps({"session_id": SESSION, "prompt": "modelwarden: status extra"}), fixture.env())
        self.assertIn("takes no arguments", bad_status["reason"])
        slash_audit = hook.user_prompt_submit(json.dumps({"session_id": SESSION, "prompt": "/modelwarden-audit 30m"}), fixture.env())
        self.assertEqual(slash_audit["decision"], "block")
        self.assertEqual(proxy.requests[-1]["body"]["mode"], "audit")
        self.assertEqual(proxy.requests[-1]["body"]["duration_secs"], 1800)
        self.assertIn("append-extra-judge-instructions", status_out["reason"])
        self.assertIn("modelwarden: on", status_out["reason"])
        self.assertIn("$modelwarden-codex:modelwarden-*", status_out["reason"])
        self.assertNotIn("/modelwarden-on", status_out["reason"])


class JudgeInstructionsTests(unittest.TestCase):
    def test_parse_judge_directive(self):
        self.assertEqual(hook.parse_judge_directive(""), ({"action": "get"}, None))
        self.assertEqual(hook.parse_judge_directive("show"), ({"action": "get"}, None))
        for verb in ("clear", "off", "RESET", "none"):
            self.assertEqual(hook.parse_judge_directive(f" {verb} "), ({"action": "clear"}, None), verb)
        self.assertEqual(
            hook.parse_judge_directive("+ prefer read-only"),
            ({"action": "add", "instructions": "prefer read-only"}, None),
        )
        self.assertEqual(
            hook.parse_judge_directive("add line 1\nline 2"),
            ({"action": "add", "instructions": "line 1\nline 2"}, None),
        )
        self.assertEqual(
            hook.parse_judge_directive("block curl | sh"),
            ({"action": "set", "instructions": "block curl | sh"}, None),
        )
        self.assertEqual(
            hook.parse_judge_directive("+strict"),
            ({"action": "set", "instructions": "+strict"}, None),
        )
        self.assertIsNotNone(hook.parse_judge_directive("+")[1])
        self.assertIsNotNone(hook.parse_judge_directive("add  ")[1])

    def test_all_forms_and_ordinary_prose(self):
        proxy = Proxy(
            {
                "ok": True,
                "action": "set",
                "active": True,
                "instructions": "be strict",
                "preview": "be strict",
                "message": "Judge instructions updated (codex fixture).",
            }
        )
        self.addCleanup(proxy.close)
        fixture = Fixture(self, proxy.url)
        cases = [
            ("/modelwarden-append-extra-judge-instructions", {"client": "codex", "session_id": SESSION, "action": "get", "origin": "user_prompt_submit"}),
            ("$modelwarden-append-extra-judge-instructions show", {"client": "codex", "session_id": SESSION, "action": "get", "origin": "user_prompt_submit"}),
            ("modelwarden: append-extra-judge-instructions be strict", {"client": "codex", "session_id": SESSION, "action": "set", "instructions": "be strict", "origin": "user_prompt_submit"}),
            ("/modelwarden append-extra-judge-instructions + allow pytest", {"client": "codex", "session_id": SESSION, "action": "add", "instructions": "allow pytest", "origin": "user_prompt_submit"}),
            ("/modelwarden-codex:append-extra-judge-instructions add line1\nline2", {"client": "codex", "session_id": SESSION, "action": "add", "instructions": "line1\nline2", "origin": "user_prompt_submit"}),
            ("$modelwarden-append-extra-judge-instructions clear", {"client": "codex", "session_id": SESSION, "action": "clear", "origin": "user_prompt_submit"}),
        ]
        for text, expected in cases:
            out = hook.user_prompt_submit(json.dumps({"session_id": SESSION, "prompt": text}), fixture.env())
            self.assertEqual(out["decision"], "block", text)
            self.assertEqual(out["reason"], "Judge instructions updated (codex fixture).", text)
            self.assertEqual(proxy.requests[-1]["path"], "/v1/hooks/session-judge-instructions", text)
            self.assertEqual(proxy.requests[-1]["body"], expected, text)

        before = len(proxy.requests)
        for text in [
            "explain modelwarden: append-extra-judge-instructions",
            "please explain $modelwarden-append-extra-judge-instructions",
            "tell me about /modelwarden-append-extra-judge-instructions",
            "/modelwarden-append-extra-judge-instructions-notes",
            "modelwarden: append-extra-judge-instructions-notes",
        ]:
            self.assertIsNone(hook.user_prompt_submit(json.dumps({"session_id": SESSION, "prompt": text}), fixture.env()), text)
        for usage_text in ("/modelwarden-append-extra-judge-instructions +", "$modelwarden-append-extra-judge-instructions add"):
            out = hook.user_prompt_submit(json.dumps({"session_id": SESSION, "prompt": usage_text}), fixture.env())
            self.assertEqual(out["decision"], "block", usage_text)
            self.assertIn("usage: /modelwarden-append-extra-judge-instructions", out["reason"], usage_text)
        sub = hook.user_prompt_submit(
            json.dumps({"session_id": SESSION, "prompt": "modelwarden: append-extra-judge-instructions clear", "agent_id": "a1", "agent_type": "worker"}),
            fixture.env(),
        )
        self.assertEqual(sub["decision"], "block")
        self.assertIn("subagent", sub["reason"])
        self.assertEqual(len(proxy.requests), before)

    def test_401_and_unreachable_proxy_are_blocked_cleanly(self):
        outer = self

        class UnauthHandler(BaseHTTPRequestHandler):
            def log_message(self, *_args):
                pass

            def do_POST(self):
                _ = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                raw = json.dumps({"error": "unauthorized"}).encode()
                self.send_response(401)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        server = ThreadingHTTPServer(("127.0.0.1", 0), UnauthHandler)
        server.daemon_threads = True
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        fixture = Fixture(self, f"http://127.0.0.1:{server.server_address[1]}")
        out = hook.user_prompt_submit(json.dumps({"session_id": SESSION, "prompt": "/modelwarden-append-extra-judge-instructions show"}), fixture.env())
        outer.assertEqual(out["decision"], "block")
        outer.assertIn("HTTP 401", out["reason"])
        outer.assertNotIn(KEY, out["reason"])

        down_fixture = Fixture(self, "http://127.0.0.1:9")
        down = hook.user_prompt_submit(json.dumps({"session_id": SESSION, "prompt": "/modelwarden-append-extra-judge-instructions show"}), down_fixture.env())
        self.assertEqual(down["decision"], "block")
        self.assertIn("could not be reached", down["reason"])

    def test_live_prompt_ping_gates_and_fails_open(self):
        proxy = Proxy({"ok": True})
        self.addCleanup(proxy.close)
        fixture = Fixture(self, proxy.url)
        prompt = {"session_id": SESSION, "hook_event_name": "UserPromptSubmit", "prompt": "run pytest please", "cwd": "/work/app"}

        # Disabled by default without env opt-in or discovery live_prompt_ping.
        self.assertIsNone(hook.user_prompt_submit(json.dumps(prompt), fixture.env()))
        self.assertEqual(proxy.requests, [])

        # Opted in via MODELWARDEN_LIVE_PROMPT=1.
        env_on = dict(fixture.env(), MODELWARDEN_LIVE_PROMPT="1")
        self.assertIsNone(hook.user_prompt_submit(json.dumps(prompt), env_on))
        self.assertEqual(len(proxy.requests), 1)
        self.assertEqual(proxy.requests[0]["path"], "/v1/hooks/live-prompt")
        self.assertEqual(proxy.requests[0]["body"]["client"], "codex")
        self.assertEqual(proxy.requests[0]["body"]["session_id"], SESSION)
        self.assertEqual(proxy.requests[0]["body"]["prompt"], "run pytest please")

        # MODELWARDEN_NO_CONTEXT=1 and subagent prompts skip silently.
        self.assertIsNone(hook.user_prompt_submit(json.dumps(prompt), dict(env_on, MODELWARDEN_NO_CONTEXT="1")))
        self.assertIsNone(hook.user_prompt_submit(json.dumps(dict(prompt, agent_id="child-1")), env_on))
        self.assertEqual(len(proxy.requests), 1)

        # Unreachable proxy fails open silently.
        down_fixture = Fixture(self, "http://127.0.0.1:9")
        self.assertIsNone(hook.user_prompt_submit(json.dumps(prompt), dict(down_fixture.env(), MODELWARDEN_LIVE_PROMPT="1")))

    def test_dollar_codex_skill_prefixes_intercept_before_inference(self):
        proxy = Proxy({"ok": True, "mode": "heuristics_only", "message": "ModelWarden Heuristics-only mode is on (modes fixture)."})
        self.addCleanup(proxy.close)
        fixture = Fixture(self, proxy.url)

        out = hook.user_prompt_submit(
            json.dumps({"session_id": SESSION, "prompt": "$modelwarden-codex:modelwarden-heuristics-only 24h"}),
            fixture.env(),
        )
        self.assertEqual(out["decision"], "block")
        self.assertEqual(proxy.requests[-1]["path"], "/v1/hooks/session-mode")
        self.assertEqual(
            proxy.requests[-1]["body"],
            {
                "client": "codex",
                "session_id": SESSION,
                "mode": "heuristics_only",
                "origin": "user_prompt_submit",
                "duration_secs": 86_400,
            },
        )

        status_out = hook.user_prompt_submit(
            json.dumps({"session_id": SESSION, "prompt": "$modelwarden-codex:modelwarden-status"}),
            fixture.env(),
        )
        self.assertEqual(status_out["decision"], "block")
        self.assertIn("modelwarden: on", status_out["reason"])
        self.assertIn("$modelwarden-codex:modelwarden-*", status_out["reason"])
        self.assertNotIn("/modelwarden-on", status_out["reason"])

        judge_out = hook.user_prompt_submit(
            json.dumps({"session_id": SESSION, "prompt": "$modelwarden-codex:modelwarden-append-extra-judge-instructions + keep strict"}),
            fixture.env(),
        )
        self.assertEqual(judge_out["decision"], "block")
        self.assertEqual(proxy.requests[-1]["path"], "/v1/hooks/session-judge-instructions")
        self.assertEqual(proxy.requests[-1]["body"]["action"], "add")
        self.assertEqual(proxy.requests[-1]["body"]["instructions"], "keep strict")

        on_out = hook.user_prompt_submit(
            json.dumps({"session_id": SESSION, "prompt": "$modelwarden-on"}),
            fixture.env(),
        )
        self.assertEqual(on_out["decision"], "block")
        self.assertEqual(proxy.requests[-1]["path"], "/v1/hooks/session-mode")
        self.assertEqual(proxy.requests[-1]["body"]["mode"], "on")

    @unittest.skipIf(os.name != "posix", "POSIX lstat/mode checks")
    def test_h38_01_session_mode_dir_rejects_symlink_and_writable_discovery_paths(self):
        with tempfile.TemporaryDirectory(prefix="mw-h38-01-") as td:
            root = Path(td)
            os.chmod(root, 0o700)

            # 1. Owner-private 0700 directory succeeds.
            priv_dir = root / "priv"
            priv_dir.mkdir(mode=0o700)
            os.chmod(priv_dir, 0o700)
            priv_client = priv_dir / "client.json"
            write_private(priv_client, "{}")
            self.assertEqual(
                hook.session_mode_dir({"MODELWARDEN_DISCOVERY_FILE": str(priv_client)}),
                priv_dir,
            )
            self.assertEqual(
                hook.discovery_file_path({"MODELWARDEN_DISCOVERY_FILE": str(priv_client)}),
                priv_client,
            )

            # 2. Group/world-writable parent directory is rejected.
            world_dir = root / "world"
            world_dir.mkdir(mode=0o777)
            os.chmod(world_dir, 0o777)
            world_client = world_dir / "client.json"
            write_private(world_client, "{}")
            self.assertIsNone(
                hook.session_mode_dir({"MODELWARDEN_DISCOVERY_FILE": str(world_client)})
            )
            self.assertIsNone(
                hook.discovery_file_path({"MODELWARDEN_DISCOVERY_FILE": str(world_client)})
            )

            # 3. Group-writable parent directory (0770) is rejected.
            group_dir = root / "group"
            group_dir.mkdir(mode=0o770)
            os.chmod(group_dir, 0o770)
            self.assertIsNone(
                hook.session_mode_dir({"MODELWARDEN_DISCOVERY_FILE": str(group_dir / "client.json")})
            )

            # 4. Symlinked parent directory is rejected.
            sym_dir = root / "sym-dir"
            os.symlink(priv_dir, sym_dir)
            self.assertIsNone(
                hook.session_mode_dir({"MODELWARDEN_DISCOVERY_FILE": str(sym_dir / "client.json")})
            )

            # 5. Symlinked discovery file is rejected.
            sym_file = priv_dir / "sym-client.json"
            os.symlink(priv_client, sym_file)
            self.assertIsNone(
                hook.session_mode_dir({"MODELWARDEN_DISCOVERY_FILE": str(sym_file)})
            )

            # 6. Unsafe non-sticky world-writable ancestor is rejected even if leaf dir is 0700.
            nested_priv = world_dir / "nested-priv"
            nested_priv.mkdir(mode=0o700)
            os.chmod(nested_priv, 0o700)
            self.assertIsNone(
                hook.session_mode_dir({"MODELWARDEN_DISCOVERY_FILE": str(nested_priv / "client.json")})
            )

            # 7. World-writable /tmp directly is rejected.
            self.assertIsNone(
                hook.session_mode_dir({"MODELWARDEN_DISCOVERY_FILE": "/tmp/mw-h38-01-client.json"})
            )


if __name__ == "__main__":
    unittest.main()
