"""Stale-trust B0/B1m/B2 (plan codex-stale-trust.md §5): the MCP server's session watch.

Everything runs in disposable folders; a module guard fails any test that would fetch the served
table from a real proxy, and the one real fetch goes to a closed loopback port.
"""

from __future__ import annotations

import io
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

PLUGIN_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PLUGIN_DIR / "scripts"))

import modelwarden_codex as controller  # noqa: E402
import modelwarden_mcp as mcp  # noqa: E402

REAL_SERVED = controller._served_plugin_digest
REAL_REPORT_SEND = controller.hook_report_send
_GUARD = None
_REPORT_GUARD = None
# B3: every report a test's watch sends, recorded instead of sent (base, kind, state, reason, thread).
REPORTS: list[tuple] = []
VERSION = "0.4.21"


# Codex Windows port (ADO Run 67; Sieve #26153). While no hook launcher is proven here (native Windows, plan I0), the
# start verdict is amber hooks_launcher_unproven before any file check. Rows that test the file checks run with that
# predicate off (file_checks_only), LauncherUnproven has the launcher's own rows, and the native rows expect it
# (assert_start_ok). Others' access is granted with an access entry on Windows (D6), mode bits elsewhere.
LAUNCHER_REASON_TEXT = "no hook launcher has been proven to start on native Windows"
# Codex gives its children SystemRoot on Windows (Run 67 W9); without it a child cannot open a socket (WinError 10106).
WINDOWS_ENV = {"SystemRoot": os.environ["SystemRoot"]} if os.name == "nt" and "SystemRoot" in os.environ else {}


def file_checks_only(test: unittest.TestCase) -> None:
    patcher = mock.patch.object(controller, "_hooks_launcher_unproven", return_value=False)
    patcher.start()
    test.addCleanup(patcher.stop)


def assert_start_ok(test: unittest.TestCase, verdict) -> None:
    """The start verdict when every file check passes: current, or amber hooks_launcher_unproven while no launcher
    is proven here."""
    if controller._hooks_launcher_unproven():
        test.assertEqual((verdict[0], getattr(verdict[1], "reason", None)), ("unconfirmed", "hooks_launcher_unproven"))
    else:
        test.assertEqual(verdict, ("current", None))


def loosen(path: Path, *, read: bool, mode: int | None = None) -> None:
    """Let other users read (read=True) or write the file: ``mode`` (default 0o644 or 0o666) on POSIX, an access
    entry on Windows (D6)."""
    if os.name == "nt":
        grant = "*S-1-5-32-545:(R)" if read else "*S-1-1-0:(W)"
        subprocess.run(["icacls", str(path), "/grant", grant], check=True, capture_output=True)
    else:
        os.chmod(path, mode if mode is not None else 0o644 if read else 0o666)


def other_owner():
    """This process no longer owns its files: its uid moved (POSIX), or SYSTEM put in the owner's place through the
    real D6 reader (Windows)."""
    if os.name == "nt":
        rules = controller._hook_rules()
        real = rules.windows_security
        return mock.patch.object(rules, "windows_security", lambda handle: ("S-1-5-18", *real(handle)[1:]))
    return mock.patch.object(controller.os, "getuid", return_value=os.getuid() + 1)
FILES = {
    ".codex-plugin/plugin.json": '{"name": "modelwarden-codex", "version": "@V@"}\n',
    "hooks/hooks.json": "{}\n",
    "hooks/run-hook.sh": "#!/bin/sh\nexit 0\n",
    "modelwarden-defaults.json": '{"schema_version": 1, "base_url": "http://192.0.2.1:9"}\n',
}


def setUpModule() -> None:
    global _GUARD

    def refuse(*_args, **_kwargs):
        raise AssertionError("a test reached the served-table fetch without a fake")

    _GUARD = mock.patch.object(controller, "_served_plugin_digest", refuse)
    _GUARD.start()

    def record(base, _home, body, _timeout):
        REPORTS.append((base, body["kind"], body["state"], body["reason"], threading.current_thread().name))
        return None

    global _REPORT_GUARD
    _REPORT_GUARD = mock.patch.object(controller, "hook_report_send", record)
    _REPORT_GUARD.start()


def tearDownModule() -> None:
    if _GUARD is not None:
        _GUARD.stop()
    if _REPORT_GUARD is not None:
        _REPORT_GUARD.stop()


def closed_port() -> int:
    probe = socket.socket()
    probe.bind(("127.0.0.1", 0))
    port = probe.getsockname()[1]
    probe.close()
    return port


class Lab:
    """A plugin root and a Codex home with hooks-mode state, in one temporary folder."""

    def __init__(self, test: unittest.TestCase, version: str = VERSION) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="mw-hook-watch-")
        test.addCleanup(self.tmp.cleanup)
        base = Path(self.tmp.name)
        self.root = base / "plugin" / version
        for relative, text in FILES.items():
            path = self.root / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text.replace("@V@", version))
        self.home = base / "codex"
        (self.home / "modelwarden").mkdir(parents=True)
        self.version = version

    @property
    def files(self) -> dict[str, str]:
        return controller._plugin_files(self.root)

    def state(self, mode: str = "hooks", *, fail_open: bool = False, digest: str | None = "files", base_url: str = "http://127.0.0.1:9") -> None:
        recorded = controller._plugin_files_digest(self.files) if digest == "files" else digest
        document = controller._hooks_state_document(
            mode, base_url, fail_open, ["k"], 1100, plugin_version=self.version, hooks_digest=recorded
        )
        path = self.home / "modelwarden" / "hooks.json"
        path.write_bytes(document)
        os.chmod(path, 0o600)  # as the controller writes it; the hook and the watch refuse others' write access

    def trust(self, kind: str) -> None:
        """The managed config.toml block enable writes: content-hash trust (Codex >= 0.166) or legacy."""
        fields = f'trusted_hash = "sha256:{"a" * 64}"\n'
        if kind == "content":
            fields += f'trusted_content_hash = "sha256:{"b" * 64}"\n'
        (self.home / "config.toml").write_text(
            f'model = "x"\n\n{controller.HOOKS_BEGIN_MARKER}\n[hooks.state."k"]\n{fields}{controller.HOOKS_END_MARKER}\n'
        )

    def facts(self) -> dict:
        return controller.hook_watch_facts(self.root, self.home)

    def served(self, **changes) -> dict:
        return {"plugin_version": self.version, "files": self.files, **changes}


class Facts(unittest.TestCase):
    def test_the_hook_home_is_the_one_the_hook_reads(self):
        self.assertEqual(controller.hook_home({"CODEX_HOME": "/x/c", "HOME": "/x/h"}), Path("/x/c").absolute())
        self.assertEqual(controller.hook_home({"HOME": "/x/h"}), Path("/x/h/.codex").absolute())
        self.assertIsNone(controller.hook_home({}))
        # MODELWARDEN_CODEX_HOME steers the controller, not the hook: the watch ignores it.
        self.assertEqual(controller.hook_home({"MODELWARDEN_CODEX_HOME": "/x/m", "HOME": "/x/h"}), Path("/x/h/.codex").absolute())

    def test_state_files_read_as_missing_invalid_or_ok(self):
        lab = Lab(self)
        self.assertEqual(lab.facts()["state"], "missing")
        state = lab.home / "modelwarden" / "hooks.json"
        for text in ("not json", '{"schema_version": 2, "mode": "hooks"}', '{"schema_version": 1, "mode": "sideways"}', "[]"):
            state.write_text(text)
            os.chmod(state, 0o600)
            self.assertEqual(lab.facts()["state"], "invalid", text)
        lab.state(fail_open=True)
        facts = lab.facts()
        self.assertEqual((facts["state"], facts["mode"], facts["fail_open"]), ("ok", "hooks", True))
        self.assertEqual(facts["recorded_digest"], controller._plugin_files_digest(lab.files))
        self.assertEqual((facts["recorded_version"], facts["version"]), (VERSION, VERSION))
        self.assertEqual(controller.hook_watch_facts(lab.root, None)["state"], "no_home")

    def test_the_trust_kind_comes_from_the_managed_block(self):
        lab = Lab(self)
        lab.state()
        self.assertIsNone(lab.facts()["trust_kind"])
        lab.trust("content")
        self.assertEqual(lab.facts()["trust_kind"], "content")
        lab.trust("legacy")
        self.assertEqual(lab.facts()["trust_kind"], "legacy")
        (lab.home / "config.toml").write_text(f"{controller.HOOKS_BEGIN_MARKER}\n")  # damaged: unknown
        self.assertIsNone(lab.facts()["trust_kind"])

    def test_the_proxy_address_is_checked_as_the_hook_checks_it(self):
        lab = Lab(self)
        with mock.patch.dict(os.environ, {"MODELWARDEN_BASE_URL": "", "MODELWARDEN_URL": "", "MODELWARDEN_URLS": ""}):
            for given, read in (
                ("http://127.0.0.1:3758/v1/", "http://127.0.0.1:3758"),
                ("https://example.test/mw", None),
                ("http://example.test/mw", None),
                ("http://@127.0.0.1:3758", None),
                ("http://127.0.0.1:3758/mw?a=1", None),
                ("http://127.0.0.1:3758/mw#frag", None),
                ("http://user:secret@example.test", None),
                ("file:///etc/passwd", None),
                ("http://", None),
            ):
                lab.state(base_url=given)
                self.assertEqual(lab.facts()["base_url"], read, given)
        with mock.patch.dict(os.environ, {"MODELWARDEN_BASE_URL": "https://example.test/mw"}):
            lab.state(base_url="https://example.test/mw")
            self.assertEqual(lab.facts()["base_url"], "https://example.test/mw")

    def test_bytecode_is_not_a_change(self):
        lab = Lab(self)
        before = lab.facts()["files"]
        (lab.root / "hooks" / "__pycache__").mkdir()
        (lab.root / "hooks" / "__pycache__" / "x.pyc").write_bytes(b"\0")
        self.assertEqual(lab.facts()["files"], before)


class StartVerdict(unittest.TestCase):
    def setUp(self) -> None:
        file_checks_only(self)

    def verdict(self, lab: Lab, served) -> tuple[str, str | None]:
        return controller.hook_watch_start(lab.facts(), served)

    def test_hooks_mode_off_is_inactive(self):
        lab = Lab(self)
        self.assertEqual(self.verdict(lab, None), ("inactive", None))
        lab.state("proxy")
        self.assertEqual(self.verdict(lab, None), ("inactive", None))

    def test_on_needs_the_recorded_digest_and_the_served_table(self):
        lab = Lab(self)
        lab.state()
        lab.trust("content")
        self.assertEqual(self.verdict(lab, lab.served()), ("current", None))
        lab.state("both")
        self.assertEqual(self.verdict(lab, lab.served()), ("current", None))

    def test_never_on_from_the_state_file_alone(self):
        lab = Lab(self)
        lab.state()
        state, line = self.verdict(lab, None)
        self.assertEqual(state, "unconfirmed")
        self.assertIn("couldn't be checked", line)

    def test_an_older_enable_that_recorded_nothing_is_unconfirmed(self):
        lab = Lab(self)
        lab.state(digest=None)
        state, line = self.verdict(lab, lab.served())
        self.assertEqual(state, "unconfirmed")
        self.assertIn("enable it again", line)

    def test_files_changed_since_enable_are_unconfirmed_not_red(self):
        # Hand-granted trust in Codex can make changed files trusted again, so the agent-writable
        # recorded digest only ever says "can't confirm" (review 04 MAJOR-4).
        lab = Lab(self)
        lab.state()
        (lab.root / "hooks" / "run-hook.sh").write_text("#!/bin/sh\n# changed\n")
        state, line = self.verdict(lab, lab.served())
        self.assertEqual(state, "unconfirmed")
        self.assertIn("changed since hooks mode was enabled", line)

    def test_skew_and_a_changed_package_are_unconfirmed(self):
        lab = Lab(self)
        lab.state()
        other = {**lab.files, ".codex-plugin/plugin.json": "0" * 64}
        state, line = self.verdict(lab, lab.served(plugin_version="0.4.22", files=other))
        self.assertEqual(state, "unconfirmed")
        self.assertIn("0.4.22", line)
        self.assertIn(VERSION, line)
        state, line = self.verdict(lab, lab.served(files={**lab.files, "modelwarden-defaults.json": "1" * 64}))
        self.assertEqual(state, "unconfirmed")
        self.assertIn("differs from the package the proxy serves", line)

    def test_unreadable_plugin_files_are_unconfirmed(self):
        lab = Lab(self)
        lab.state()
        served = lab.served()
        os.symlink(lab.root / "hooks" / "run-hook.sh", lab.root / "hooks" / "alias.sh")
        state, line = self.verdict(lab, served)
        self.assertEqual(state, "unconfirmed")
        self.assertIn("can't be read", line)


class SessionChange(unittest.TestCase):
    def setUp(self) -> None:
        self.lab = Lab(self)
        self.lab.state()
        self.start = self.lab.facts()

    def change(self):
        return controller.hook_watch_change(self.start, self.lab.facts())

    def test_nothing_changed_is_quiet(self):
        self.assertIsNone(self.change())

    def test_an_added_file_is_off_on_content_hash_codex(self):  # M1C: every later hook untrusted
        self.lab.trust("content")
        self.start = self.lab.facts()
        (self.lab.root / "hooks" / "debug.log").write_text("x")
        state, line = self.change()
        self.assertEqual(state, "off")
        self.assertIn("are OFF", line)
        self.assertIn("changed during this session", line)

    def test_on_legacy_codex_a_change_means_changed_code_is_running(self):
        self.lab.trust("legacy")
        self.start = self.lab.facts()
        (self.lab.root / "hooks" / "run-hook.sh").write_text("#!/bin/sh\n")
        state, line = self.change()
        self.assertEqual(state, "off")
        self.assertNotIn("are OFF", line)
        self.assertIn("may now run code", line)
        self.assertIn("Reinstall the plugin", line)

    def test_an_unknown_trust_kind_names_both_cases(self):
        (self.lab.root / "hooks" / "debug.log").write_text("x")
        state, line = self.change()
        self.assertEqual(state, "off")
        self.assertIn("may be OFF or running changed code", line)

    def test_a_changed_file_is_off(self):
        (self.lab.root / "hooks" / "run-hook.sh").write_text("#!/bin/sh\n")
        self.assertEqual(self.change()[0], "off")

    def test_a_removed_root_is_off(self):
        for path in sorted(self.lab.root.rglob("*"), reverse=True):
            path.rmdir() if path.is_dir() else path.unlink()
        self.lab.root.rmdir()
        state, line = self.change()
        self.assertEqual(state, "off")
        self.assertIn("removed", line)

    def test_a_deleted_or_damaged_state_file_is_off(self):
        state_file = self.lab.home / "modelwarden" / "hooks.json"
        state_file.write_text("{")
        self.assertEqual(self.change()[0], "off")
        state_file.unlink()
        state, line = self.change()
        self.assertEqual(state, "off")
        self.assertIn("state file", line)

    def test_fail_open_turned_on_is_raised_with_its_own_state(self):
        self.lab.state(fail_open=True)
        state, line = self.change()
        self.assertEqual(state, "fail_open")
        self.assertIn("fail_open", line)

    def test_fail_open_on_since_enable_is_not_a_change(self):
        self.lab.state(fail_open=True)
        self.start = self.lab.facts()
        self.assertIsNone(self.change())

    def test_hooks_mode_turned_off_is_inactive_not_red(self):
        self.lab.state("proxy")
        self.assertEqual(self.change(), ("inactive", None))

    def test_a_session_that_started_with_hooks_off_never_raises(self):
        lab = Lab(self)
        start = lab.facts()
        (lab.root / "hooks" / "debug.log").write_text("x")
        self.assertIsNone(controller.hook_watch_change(start, lab.facts()))


class ServedFetch(unittest.TestCase):
    def test_the_fetch_goes_to_the_state_base_url_with_the_hook_key(self):
        lab = Lab(self)
        lab.state(base_url="http://127.0.0.1:9/mw")
        (lab.home / "modelwarden" / "hooks-client-key").write_text("mw-test-key\n")
        os.chmod(lab.home / "modelwarden" / "hooks-client-key", 0o600)
        calls = []

        def record(base, key, timeout):
            calls.append((base, key, timeout))
            return lab.served()

        with (
            mock.patch.object(controller, "_served_plugin_digest", record),
            mock.patch.dict(os.environ, {"MODELWARDEN_CLIENT_API_KEY": "", "MODELWARDEN_BASE_URL": "http://127.0.0.1:9/mw"}),
        ):
            self.assertEqual(controller.hook_watch_served(lab.facts(), lab.home), lab.served())
        self.assertEqual(calls, [("http://127.0.0.1:9/mw", "mw-test-key", controller.HOOK_WATCH_SERVED_TIMEOUT_SECONDS)])

        # H704-01: an unpinned hooks.json base_url never receives the 0600 hook key.
        calls.clear()
        with (
            mock.patch.object(controller, "_served_plugin_digest", record),
            mock.patch.dict(os.environ, {"MODELWARDEN_CLIENT_API_KEY": "", "MODELWARDEN_BASE_URL": "", "MODELWARDEN_URL": "", "MODELWARDEN_URLS": ""}),
        ):
            self.assertEqual(controller.hook_watch_served(lab.facts(), lab.home), lab.served())
        self.assertEqual(calls, [("http://127.0.0.1:9/mw", None, controller.HOOK_WATCH_SERVED_TIMEOUT_SECONDS)])

    def test_no_fetch_while_hooks_mode_is_off(self):
        lab = Lab(self)
        lab.state("proxy")
        self.assertIsNone(controller.hook_watch_served(lab.facts(), lab.home))  # the guard would fail a fetch

    def test_an_unreachable_proxy_reads_as_none(self):
        lab = Lab(self)
        lab.state(base_url=f"http://127.0.0.1:{closed_port()}")
        with mock.patch.object(controller, "_served_plugin_digest", REAL_SERVED):
            self.assertIsNone(controller.hook_watch_served(lab.facts(), lab.home))


class Capture:
    """A loopback stand-in for the proxy that serves a table and records each request's key."""

    def __init__(self, test: unittest.TestCase, table: dict) -> None:
        import http.server

        body = json.dumps({"client": "codex", "digest_format": controller.PLUGIN_DIGEST_FORMAT,
                           "plugin_version": table["plugin_version"], "files": table["files"],
                           "hooks_digest": controller._plugin_files_digest(table["files"])}).encode()
        self.requests: list[str | None] = []
        self.posts: list[dict] = []  # B3 reports: path, key, content type and the JSON body
        self.post_status = 204
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                outer.requests.append(self.headers.get("Authorization"))
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(body)

            def do_POST(self):
                raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                outer.posts.append({"path": self.path, "auth": self.headers.get("Authorization"),
                                    "type": self.headers.get("Content-Type"), "body": json.loads(raw)})
                self.send_response(outer.post_status)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, *_args):
                pass

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        test.addCleanup(self.server.server_close)
        test.addCleanup(self.server.shutdown)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"


class LauncherUnproven(unittest.TestCase):
    """Sieve #26153: while no hook launcher is proven here (I0), the start verdict is amber hooks_launcher_unproven
    and never current; a refused state and hooks mode off keep their own verdicts, and the files are not looked at."""

    def verdict(self, lab: Lab, served, *, windows: bool = True) -> tuple[str, str | None]:
        facts = lab.facts()
        with mock.patch.object(controller, "_on_windows", return_value=windows):
            return controller.hook_watch_start(facts, served)

    def assert_unproven(self, verdict) -> None:
        state, line = verdict
        self.assertEqual((state, line.reason), ("unconfirmed", "hooks_launcher_unproven"))
        self.assertIn(LAUNCHER_REASON_TEXT, line)

    def test_matching_files_and_proxy_are_amber_and_current_only_elsewhere(self):
        lab = Lab(self)
        lab.state()
        lab.trust("content")
        self.assert_unproven(self.verdict(lab, lab.served()))
        self.assertEqual(self.verdict(lab, lab.served(), windows=False), ("current", None))

    def test_a_refused_state_is_still_state_refused(self):
        lab = Lab(self)
        lab.state()
        facts = {**lab.facts(), "state": "refused"}
        with mock.patch.object(controller, "_on_windows", return_value=True):
            state, line = controller.hook_watch_start(facts, lab.served())
        self.assertEqual((state, line.reason), ("unconfirmed", "state_refused"))

    def test_hooks_mode_off_is_still_inactive(self):
        lab = Lab(self)
        lab.state("proxy")
        self.assertEqual(self.verdict(lab, lab.served()), ("inactive", None))

    def test_changed_files_still_read_as_launcher_unproven(self):
        lab = Lab(self)
        lab.state()
        (lab.root / "hooks" / "run-hook.sh").write_text("#!/bin/sh\n# changed\n")
        self.assert_unproven(self.verdict(lab, lab.served()))
        self.assertEqual(self.verdict(lab, lab.served(), windows=False)[1].reason, "files_changed_since_enable")


class FileRules(unittest.TestCase):
    """Sieve #23589: the state and key are read with the hook's own rules, so the key never goes
    where the hook would not send it."""

    def setUp(self) -> None:
        self.lab = Lab(self)
        self.capture = Capture(self, self.lab.served())
        self.lab.state(base_url=self.capture.url)
        self.lab.trust("content")
        self.state = self.lab.home / "modelwarden" / "hooks.json"
        self.key = self.lab.home / "modelwarden" / "hooks-client-key"
        self.key.write_text("mw-test-key\n")
        os.chmod(self.state, 0o600)
        os.chmod(self.key, 0o600)
        patcher = mock.patch.object(controller, "_served_plugin_digest", REAL_SERVED)
        patcher.start()
        self.addCleanup(patcher.stop)
        env = mock.patch.dict(os.environ, {"MODELWARDEN_CLIENT_API_KEY": "", "MODELWARDEN_BASE_URL": self.capture.url})
        env.start()
        self.addCleanup(env.stop)

    def run_start(self) -> tuple[str, str | None]:
        facts = self.lab.facts()
        return controller.hook_watch_start(facts, controller.hook_watch_served(facts, self.lab.home))

    def test_control_a_private_state_and_key_fetch_once_with_the_key(self):
        assert_start_ok(self, self.run_start())  # Sieve #26153's native row: amber where no launcher is proven
        self.assertEqual(self.capture.requests, ["Bearer mw-test-key"])

    def test_a_group_writable_state_is_not_trusted(self):
        loosen(self.state, read=False, mode=0o664)  # group write only on POSIX
        state, line = self.run_start()
        self.assertEqual(state, "unconfirmed")
        self.assertIn("isn't trusted", line)
        self.assertEqual(self.capture.requests, [])

    def test_a_linked_state_is_not_trusted(self):
        real = self.lab.home / "modelwarden" / "real-state.json"
        self.state.rename(real)
        os.symlink(real, self.state)
        self.assertEqual(self.run_start()[0], "unconfirmed")
        self.assertEqual(self.capture.requests, [])

    def test_a_key_others_can_read_is_never_sent(self):
        loosen(self.key, read=True)
        state, line = self.run_start()
        self.assertEqual(state, "unconfirmed")
        self.assertEqual(self.capture.requests, [])

    def test_files_owned_by_another_user_are_not_trusted(self):
        # Sieve #23598: the owner rule without root (other_owner: the uid moved, or SYSTEM as the owner on Windows).
        with other_owner():
            state, line = self.run_start()
        self.assertEqual(state, "unconfirmed")
        self.assertIn("isn't trusted", line)
        self.assertEqual(self.capture.requests, [])
        with self.assertRaises(controller.ControllerError) as raised, other_owner():
            controller._owned_file_bytes(self.key, controller.HOOK_MAX_KEY_BYTES, private=True)
        self.assertRegex(raised.exception.message, "owned by (another user|S-1-5-18)")

    def test_the_second_key_name_is_read_as_the_hook_reads_it(self):
        self.key.unlink()
        other = self.lab.home / "modelwarden" / "client-api-key"
        other.write_text("mw-other-key\n")
        os.chmod(other, 0o600)
        assert_start_ok(self, self.run_start())
        self.assertEqual(self.capture.requests, ["Bearer mw-other-key"])

    def test_a_state_made_writable_mid_session_is_off(self):
        start = self.lab.facts()
        loosen(self.state, read=False)
        state, line = controller.hook_watch_change(start, self.lab.facts())
        self.assertEqual(state, "off")
        self.assertIn("changeable by others", line)


class McpWiring(unittest.TestCase):
    """The watch inside the MCP server, in process, with the server's own globals reset."""

    def setUp(self) -> None:
        self.lab = Lab(self)
        self.out = io.StringIO()
        for patcher in (
            mock.patch.object(mcp, "_HOOK_PLUGIN_ROOT", self.lab.root),
            mock.patch.object(mcp, "_HOOK_WATCH", None),
            mock.patch.object(sys, "stdout", self.out),
            mock.patch.dict(os.environ, {"CODEX_HOME": str(self.lab.home), "HOME": self.lab.tmp.name}),
        ):
            patcher.start()
            self.addCleanup(patcher.stop)
        file_checks_only(self)

    def initialize(self) -> dict:
        response, _ = mcp._dispatch({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
        return response["result"]

    def serve(self, table) -> None:
        patcher = mock.patch.object(controller, "_served_plugin_digest", lambda *_a: table)
        patcher.start()
        self.addCleanup(patcher.stop)

    def notices(self) -> list[dict]:
        return [json.loads(line) for line in self.out.getvalue().splitlines() if '"notifications/message"' in line]

    def tool(self) -> dict:
        return mcp._tool_result("modelwarden_codex_status", {})["structuredContent"]

    def test_hooks_mode_off_changes_nothing(self):
        result = self.initialize()
        self.assertNotIn("logging", result["capabilities"])
        self.assertNotIn("instructions", result)
        mcp._start_hook_watch()
        self.assertIsNone(mcp._HOOK_WATCH.thread)
        self.assertNotIn("hook_checks", self.tool())

    def test_refused_state_file_includes_instructions_in_initialize(self):
        self.lab.state()
        os.chmod(self.lab.home / "modelwarden" / "hooks.json", 0o664)
        result = self.initialize()
        self.assertFalse(mcp._HOOK_WATCH.active)
        self.assertEqual(mcp._HOOK_WATCH.snapshot()[0], "unconfirmed")
        self.assertNotIn("logging", result["capabilities"])
        self.assertIn("isn't trusted", result["instructions"])
        self.assertEqual(self.tool()["hook_checks"]["state"], "unconfirmed")
        self.assertIn("isn't trusted", self.tool()["hook_checks"]["message"])

    def test_a_verified_session_is_quiet(self):
        self.lab.state()
        self.lab.trust("content")
        self.serve(self.lab.served())
        result = self.initialize()
        self.assertEqual(result["capabilities"]["logging"], {})
        self.assertNotIn("instructions", result)
        mcp._HOOK_WATCH.check_start()
        self.assertEqual(mcp._HOOK_WATCH.snapshot(), ("current", None))
        self.assertEqual(self.notices(), [])
        self.assertNotIn("hook_checks", self.tool())

    def test_the_local_hint_rides_initialize_and_every_tool_result(self):
        self.lab.state(digest=None)
        self.serve(self.lab.served())
        result = self.initialize()
        self.assertIn("enable it again", result["instructions"])
        checks = self.tool()["hook_checks"]
        self.assertEqual(checks["state"], "unconfirmed")
        mcp._HOOK_WATCH.check_start()  # the same line again: no second notice
        self.assertEqual(self.notices(), [])

    def test_an_unreachable_proxy_is_one_warning_notice(self):
        self.lab.state()
        self.serve(None)
        self.initialize()
        mcp._HOOK_WATCH.check_start()
        mcp._HOOK_WATCH.check_start()
        notices = self.notices()
        self.assertEqual(len(notices), 1)
        self.assertEqual(notices[0]["params"]["level"], "warning")
        self.assertIn("couldn't be checked", notices[0]["params"]["data"])
        self.assertEqual(self.tool()["hook_checks"]["state"], "unconfirmed")

    def wait_for(self, state: str) -> None:
        deadline = time.monotonic() + 5
        while mcp._HOOK_WATCH.snapshot()[0] != state and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertEqual(mcp._HOOK_WATCH.snapshot()[0], state)

    def test_the_watch_thread_raises_once_per_change_and_keeps_watching(self):
        self.lab.state()
        self.lab.trust("content")
        self.serve(self.lab.served())
        self.initialize()
        added = self.lab.root / "hooks" / "debug.log"
        with mock.patch.object(controller, "HOOK_WATCH_INTERVAL_SECONDS", 0.02):
            mcp._start_hook_watch()
            thread = mcp._HOOK_WATCH.thread
            self.addCleanup(thread.join, 5)
            self.addCleanup(mcp._HOOK_WATCH.stopped.set)
            self.wait_for("current")
            added.write_text("x")
            self.wait_for("off")
            time.sleep(0.1)  # several more checks: still one notice for this change
            self.assertEqual(self.tool()["hook_checks"]["state"], "off")
            added.unlink()  # changed back: amber, never green again in this session
            self.wait_for("unconfirmed")
            self.lab.state(fail_open=True)  # a later, different change is still seen
            self.wait_for("fail_open")
        self.assertTrue(thread.is_alive(), "the watch keeps going after a raise")
        levels = [(n["params"]["level"], n["params"]["data"][:40]) for n in self.notices()]
        self.assertEqual([level for level, _ in levels], ["error", "warning", "error"], levels)
        self.assertIn("are OFF", self.notices()[0]["params"]["data"])
        self.assertIn("changed back", self.notices()[1]["params"]["data"])

    def test_a_failing_watch_reports_itself(self):
        self.lab.state()
        self.serve(self.lab.served())
        self.initialize()
        with mock.patch.object(controller, "hook_watch_start", side_effect=RuntimeError("boom")):
            mcp._HOOK_WATCH.run()
        self.assertEqual(mcp._HOOK_WATCH.snapshot(), ("off", mcp.HOOK_LINE_WATCH_STOPPED))
        self.assertNotIn("boom", self.out.getvalue())

    def test_notices_and_responses_never_interleave(self):
        self.lab.state()
        self.serve(None)
        self.initialize()
        writers = [threading.Thread(target=mcp._notify, args=("warning", "x" * 2000)) for _ in range(8)]
        writers += [threading.Thread(target=mcp._write, args=({"jsonrpc": "2.0", "id": n, "result": {"y": "z" * 2000}},)) for n in range(8)]
        for thread in writers:
            thread.start()
        for thread in writers:
            thread.join()
        lines = self.out.getvalue().splitlines()
        self.assertEqual(len(lines), 16)
        for line in lines:
            json.loads(line)


class ReportReasons(unittest.TestCase):
    """B3: every session line carries the one wire reason the endpoint accepts for it."""

    def setUp(self) -> None:
        file_checks_only(self)

    def test_each_start_verdict_has_its_reason(self):
        lab = Lab(self)
        lab.state()
        lab.trust("content")
        facts = lab.facts()
        cases = [
            ("proxy_unchecked", facts, None),
            ("version_skew", facts, lab.served(plugin_version="9.9.9", files={})),
            ("package_differs", facts, lab.served(files={})),
            ("files_unreadable", dict(facts, files=None), lab.served()),
            ("older_enable", dict(facts, recorded_digest=None), lab.served()),
            ("files_changed_since_enable", dict(facts, recorded_digest="0" * 64), lab.served()),
            ("state_refused", dict(facts, state="refused"), lab.served()),
            ("trust_unknown", dict(facts, trust_kind=None), lab.served()),
        ]
        for code, given, served in cases:
            state, line = controller.hook_watch_start(given, served)
            self.assertEqual((state, controller.hook_line_reason(line)), ("unconfirmed", code), code)
        self.assertEqual(controller.hook_watch_start(facts, lab.served()), ("current", None))
        self.assertEqual(controller.hook_line_reason(None), "none")

    def test_each_session_change_has_its_reason(self):
        for kind in ("content", "legacy"):
            lab = Lab(self)
            lab.state()
            lab.trust(kind)
            start = lab.facts()
            cases = [
                ("root_removed", dict(start, root_present=False)),
                ("files_changed", dict(start, files={})),
                ("state_damaged", dict(start, state="invalid")),
                ("fail_open_on", dict(start, fail_open=True)),
            ]
            for code, now in cases:
                _state, line = controller.hook_watch_change(start, now)
                self.assertEqual(controller.hook_line_reason(line), code, (kind, code))
                self.assertEqual(json.loads(json.dumps(line)), str(line), "the line serialises as its text")
        self.assertEqual(controller.hook_line_reason(mcp._HOOK_LINE_UNDONE), "undone")
        self.assertEqual(controller.hook_line_reason(mcp.HOOK_LINE_WATCH_STOPPED), "watch_stopped")


class ReportBody(unittest.TestCase):
    """B3: the body has exactly the endpoint's fields, each in the shape the endpoint checks."""

    IDENTITY = {"instance": "a" * 32, "secret": "b" * 64}

    def body(self, lab: Lab, **changes) -> dict:
        facts = lab.facts()
        args = {"kind": "state", "identity": self.IDENTITY, "state": "current", "line": None,
                "start": facts, "now": facts, "home": lab.home, **changes}
        return controller.hook_report_body(**args)

    def test_the_fields_and_their_shapes(self):
        lab = Lab(self)
        lab.state()
        lab.trust("content")
        with mock.patch.object(controller, "_machine_host", return_value="box-a.example.test"):
            body = self.body(lab)
        self.assertEqual(set(body), {"v", "client", "kind", "instance", "secret", "state", "reason", "plugin_version",
                                     "mode", "trust_kind", "fail_open", "state_file", "home", "resolved_home", "host"})
        self.assertEqual(
            (body["v"], body["client"], body["state"], body["reason"], body["mode"], body["trust_kind"], body["state_file"]),
            (1, "codex", "current", "none", "hooks", "content", "ok"),
        )
        self.assertEqual((body["plugin_version"], body["fail_open"], body["host"]), (VERSION, False, "box-a.example.test"))
        self.assertEqual(body["home"], controller.hashlib.sha256(str(lab.home).encode()).hexdigest()[:16])
        self.assertRegex(body["resolved_home"], r"^[0-9a-f]{16}$")
        text = json.dumps(body)
        self.assertLessEqual(len(text), 4096)
        self.assertNotIn(str(lab.home), text, "a home travels as a hash")

    def test_the_host_goes_only_when_host_identity_is_on_and_the_name_is_plain(self):
        lab = Lab(self)
        lab.state()
        with mock.patch.object(controller, "_machine_host", return_value="box a"):
            self.assertNotIn("host", self.body(lab))
        with mock.patch.object(controller, "_machine_host", return_value="box-a"), \
                mock.patch.object(controller, "_send_host_identity", return_value=False):
            self.assertNotIn("host", self.body(lab))

    def test_an_unreadable_state_mid_session_keeps_the_start_values(self):
        lab = Lab(self)
        lab.state()
        lab.trust("legacy")
        start = lab.facts()
        now = dict(start, state="invalid", mode=None, trust_kind=None, fail_open=None)
        body = self.body(lab, start=start, now=now, state="off", line=controller.HookLine("x", "state_damaged"))
        self.assertEqual(
            (body["state"], body["reason"], body["mode"], body["trust_kind"], body["state_file"], body["fail_open"]),
            ("off", "state_damaged", "hooks", "legacy", "invalid", False),
        )

    def test_hooks_mode_turned_off_reports_inactive_with_mode_proxy(self):
        lab = Lab(self)
        lab.state()
        start = lab.facts()
        lab.state(mode="proxy")
        body = self.body(lab, start=start, now=lab.facts(), state="inactive")
        self.assertEqual((body["state"], body["mode"]), ("inactive", "proxy"))

    def test_off_state_with_mode_proxy_and_changed_or_missing_files_sends_valid_wire_mode(self):
        lab = Lab(self)
        lab.state(mode="hooks")
        start = lab.facts()
        (lab.root / "hooks" / "run-hook.sh").write_text("#!/bin/sh\n# changed\n")
        lab.state(mode="proxy")
        now_changed = lab.facts()
        state_changed, line_changed = controller.hook_watch_change(start, now_changed)
        self.assertEqual(state_changed, "off")
        body_changed = self.body(lab, start=start, now=now_changed, state=state_changed, line=line_changed)
        self.assertEqual((body_changed["state"], body_changed["mode"]), ("off", "hooks"))
        self.assertIn(body_changed["mode"], ("hooks", "both"))

        shutil.rmtree(lab.root)
        now_missing = lab.facts()
        state_missing, line_missing = controller.hook_watch_change(start, now_missing)
        self.assertEqual(state_missing, "off")
        body_missing = self.body(lab, start=start, now=now_missing, state=state_missing, line=line_missing)
        self.assertEqual((body_missing["state"], body_missing["mode"]), ("off", "hooks"))
        self.assertIn(body_missing["mode"], ("hooks", "both"))

    @unittest.skipIf(controller._on_windows(), "D5: MODELWARDEN_CODEX_HOME is refused on native Windows "
                                               "(test_windows_port's WindowsHomeRule asserts it)")
    def test_the_resolved_home_differs_only_when_the_controller_reads_another_home(self):
        lab = Lab(self)
        lab.state()
        with mock.patch.dict(os.environ, {"CODEX_HOME": str(lab.home), "MODELWARDEN_CODEX_HOME": ""}):
            same = self.body(lab)
        with mock.patch.dict(os.environ, {"MODELWARDEN_CODEX_HOME": str(lab.root)}):
            other = self.body(lab)
        self.assertEqual(same["home"], same["resolved_home"])
        self.assertNotEqual(other["home"], other["resolved_home"])


class ReportSend(unittest.TestCase):
    """B3: the real sender posts to the hook's checked base_url with the key read under the hook's rules."""

    def setUp(self) -> None:
        self.lab = Lab(self)
        self.capture = Capture(self, self.lab.served())
        self.lab.state(base_url=self.capture.url + "/v1")
        self.key = self.lab.home / "modelwarden" / "hooks-client-key"
        self.key.write_text("mw-test-key\n")
        os.chmod(self.key, 0o600)
        env = mock.patch.dict(os.environ, {"MODELWARDEN_CLIENT_API_KEY": "", "MODELWARDEN_BASE_URL": self.capture.url})
        env.start()
        self.addCleanup(env.stop)
        self.body = {"v": 1, "kind": "state"}

    def send(self) -> int | None:
        return REAL_REPORT_SEND(self.lab.facts()["base_url"], self.lab.home, self.body, 2.0)

    def test_it_posts_json_with_the_hook_key(self):
        self.assertEqual(self.send(), 204)
        self.assertEqual(self.capture.posts, [{"path": "/v1/hooks/client-status", "auth": "Bearer mw-test-key",
                                               "type": "application/json", "body": self.body}])

    def test_a_key_others_can_read_is_never_sent(self):
        loosen(self.key, read=True)
        self.assertIsNone(self.send())
        self.assertEqual(self.capture.posts, [])

    def test_the_status_comes_back_and_an_unreachable_proxy_is_none(self):
        self.capture.post_status = 403
        self.assertEqual(self.send(), 403)
        self.assertIsNone(REAL_REPORT_SEND(f"http://127.0.0.1:{closed_port()}", self.lab.home, self.body, 2.0))


class ReportWatch(unittest.TestCase):
    """B3 in the MCP watch: the start verdict, each transition, heartbeats and ended, on the watch thread."""

    def setUp(self) -> None:
        file_checks_only(self)
        self.lab = Lab(self)
        self.out = io.StringIO()
        for patcher in (
            mock.patch.object(mcp, "_HOOK_PLUGIN_ROOT", self.lab.root),
            mock.patch.object(mcp, "_HOOK_WATCH", None),
            mock.patch.object(mcp, "_CLOSING", False),
            mock.patch.object(sys, "stdout", self.out),
            mock.patch.dict(os.environ, {"CODEX_HOME": str(self.lab.home), "HOME": self.lab.tmp.name}),
        ):
            patcher.start()
            self.addCleanup(patcher.stop)
        REPORTS.clear()

    def watch(self, table) -> mcp._HookWatch:
        patcher = mock.patch.object(controller, "_served_plugin_digest", lambda *_a: table)
        patcher.start()
        self.addCleanup(patcher.stop)
        mcp._HOOK_WATCH = None
        mcp._dispatch({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
        return mcp._HOOK_WATCH

    def sent(self) -> list[tuple[str, str, str]]:
        return [(kind, state, reason) for _base, kind, state, reason, _thread in REPORTS]

    def wait(self, predicate) -> None:
        deadline = time.monotonic() + 5
        while not predicate() and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertTrue(predicate(), self.sent())

    def test_hooks_mode_off_reports_nothing(self):
        self.lab.state(mode="proxy")
        self.watch(None).run()
        self.assertEqual(REPORTS, [])

    def test_the_start_verdict_is_reported_once_even_when_it_matches_the_hint(self):
        self.lab.state(digest=None)
        watch = self.watch(None)
        self.assertEqual(watch.snapshot()[0], "unconfirmed")  # the local hint already says so
        watch.check_start()
        self.assertEqual(self.sent(), [("state", "unconfirmed", "older_enable")])
        self.assertEqual(REPORTS[0][0], "http://127.0.0.1:9", "the state's checked base_url")

    def test_transitions_heartbeats_and_ended_go_from_the_watch_thread(self):
        self.lab.state()
        self.lab.trust("content")
        watch = self.watch(self.lab.served())
        with mock.patch.object(controller, "HOOK_WATCH_INTERVAL_SECONDS", 0.02):
            mcp._start_hook_watch()
            self.addCleanup(watch.thread.join, 5)
            self.addCleanup(watch.stopped.set)
            self.wait(lambda: ("heartbeat", "current", "none") in self.sent())
            (self.lab.root / "hooks" / "debug.log").write_text("x")
            self.wait(lambda: ("state", "off", "files_changed") in self.sent())
            time.sleep(0.1)  # more checks: the change is reported once
            mcp._close_writes()  # stops the watch and waits for its `ended`
        sent = self.sent()
        self.assertEqual(sent[0], ("state", "current", "none"))
        self.assertEqual(sent.count(("state", "off", "files_changed")), 1, sent)
        self.assertEqual(sent[-1], ("ended", "off", "files_changed"))
        self.assertFalse(watch.thread.is_alive())
        self.assertEqual({thread for *_rest, thread in REPORTS}, {"modelwarden-hook-watch"}, "never the MCP loop")

    def test_a_refusing_proxy_ends_reporting_for_the_session(self):
        for status in controller.HOOK_REPORT_STOP_STATUSES:
            with self.subTest(status=status):
                self.lab.state()
                watch = self.watch(self.lab.served())
                calls: list[str] = []
                with mock.patch.object(controller, "hook_report_send", lambda _b, _h, body, _t: calls.append(body["kind"]) or status):
                    watch.check_start()
                    watch.set("off", controller.HookLine("x", "files_changed"))
                    watch.report("heartbeat")
                self.assertEqual(calls, ["state"])

    def test_other_answers_wait_for_the_next_event_and_nothing_is_retried(self):
        self.lab.state()
        watch = self.watch(self.lab.served())
        answers = iter([429, None, 409])
        calls: list[str] = []
        with mock.patch.object(controller, "hook_report_send", lambda _b, _h, body, _t: calls.append(body["kind"]) or next(answers)):
            watch.check_start()
            watch.set("off", controller.HookLine("x", "files_changed"))
            watch.report("heartbeat")
        self.assertEqual(calls, ["state", "state", "heartbeat"])

    def test_with_no_launcher_proven_the_watch_never_turns_current(self):
        # Sieve #26153 (B1m): check_once never sets current, so the start's amber stays.
        self.lab.state()
        with mock.patch.object(controller, "_hooks_launcher_unproven", return_value=True), \
                mock.patch.object(controller, "hook_report_send", lambda *_a: 204):
            watch = self.watch(self.lab.served())
            watch.check_start()
            for _ in range(3):
                watch.check_once()
        state, line = watch.snapshot()
        self.assertEqual((state, line.reason), ("unconfirmed", "hooks_launcher_unproven"))

    def test_a_reporter_fault_never_changes_the_sessions_line(self):
        self.lab.state()
        self.lab.trust("content")
        watch = self.watch(self.lab.served())
        with mock.patch.object(controller, "hook_report_body", side_effect=RuntimeError("boom")):
            watch.check_start()
            watch.check_once()
        self.assertEqual(watch.snapshot(), ("current", None))


class ServerProcess(unittest.TestCase):
    """The real server as Codex starts it, from a scratch copy of the plugin (its own root)."""

    def test_the_real_server_reports_its_start_verdict_and_ended(self):
        with tempfile.TemporaryDirectory(prefix="mw-hook-watch-proc-") as tmp:
            base = Path(tmp)
            root = base / "plugin"
            (root / "scripts").mkdir(parents=True)
            for source in sorted((PLUGIN_DIR / "scripts").iterdir()):
                if source.is_file():
                    (root / "scripts" / source.name).write_bytes(source.read_bytes())
            (root / "hooks").mkdir()  # the controller reads files with the hook's own rules (D6 on Windows)
            for source in sorted((PLUGIN_DIR / "hooks").iterdir()):
                if source.is_file():
                    (root / "hooks" / source.name).write_bytes(source.read_bytes())
            (root / ".codex-plugin").mkdir()
            (root / ".codex-plugin" / "plugin.json").write_text(json.dumps({"name": "modelwarden-codex", "version": VERSION}))
            home = base / "codex"
            (home / "modelwarden").mkdir(parents=True)
            capture = Capture(self, {"plugin_version": VERSION, "files": {}})
            (home / "modelwarden" / "hooks.json").write_bytes(
                controller._hooks_state_document("hooks", capture.url, False, ["k"], 1100, plugin_version=VERSION, hooks_digest=None)
            )
            os.chmod(home / "modelwarden" / "hooks.json", 0o600)
            # The background refresh goes to a closed port, never a real proxy.
            env = {"PATH": os.environ.get("PATH", ""), "CODEX_HOME": str(home), "HOME": str(base),
                   "MODELWARDEN_BASE_URL": f"http://127.0.0.1:{closed_port()}",
                   "PYTHONDONTWRITEBYTECODE": "1", "LANG": "C.UTF-8",
                   **WINDOWS_ENV}
            messages = [
                {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}},
                {"jsonrpc": "2.0", "method": "notifications/initialized"},
            ]
            done = subprocess.run([sys.executable, "-B", str(root / "scripts" / "modelwarden_mcp.py")], cwd=root, env=env,
                                  input="\n".join(json.dumps(m) for m in messages) + "\n", capture_output=True, text=True, timeout=20)
        self.assertEqual(done.returncode, 0, done.stderr)
        bodies = [post["body"] for post in capture.posts]
        reason = "hooks_launcher_unproven" if controller._hooks_launcher_unproven() else "older_enable"
        self.assertEqual([(b["kind"], b["state"], b["reason"]) for b in bodies],
                         [("state", "unconfirmed", reason), ("ended", "unconfirmed", reason)])
        self.assertEqual({post["path"] for post in capture.posts}, {"/v1/hooks/client-status"})
        self.assertEqual(len({(b["instance"], b["secret"]) for b in bodies}), 1, "one identity per process")
        self.assertEqual(bodies[0]["home"], bodies[0]["resolved_home"])
        self.assertNotIn(str(home), done.stdout + done.stderr)

    def test_initialize_answers_first_and_carries_the_hint(self):
        with tempfile.TemporaryDirectory(prefix="mw-hook-watch-proc-") as tmp:
            base = Path(tmp)
            root = base / "plugin"
            (root / "scripts").mkdir(parents=True)
            for source in sorted((PLUGIN_DIR / "scripts").iterdir()):
                if source.is_file():
                    (root / "scripts" / source.name).write_bytes(source.read_bytes())
            (root / "hooks").mkdir()  # the controller reads files with the hook's own rules (D6 on Windows)
            for source in sorted((PLUGIN_DIR / "hooks").iterdir()):
                if source.is_file():
                    (root / "hooks" / source.name).write_bytes(source.read_bytes())
            (root / ".codex-plugin").mkdir()
            (root / ".codex-plugin" / "plugin.json").write_text(json.dumps({"name": "modelwarden-codex", "version": VERSION}))
            home = base / "codex"
            (home / "modelwarden").mkdir(parents=True)
            closed = f"http://127.0.0.1:{closed_port()}"
            (home / "modelwarden" / "hooks.json").write_bytes(
                controller._hooks_state_document("hooks", closed, False, ["k"], 1100, plugin_version=VERSION, hooks_digest=None)
            )
            os.chmod(home / "modelwarden" / "hooks.json", 0o600)
            env = {"PATH": os.environ.get("PATH", ""), "CODEX_HOME": str(home), "HOME": str(base),
                   "MODELWARDEN_BASE_URL": closed, "PYTHONDONTWRITEBYTECODE": "1", "LANG": "C.UTF-8",
                   **WINDOWS_ENV}
            messages = [
                {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}},
                {"jsonrpc": "2.0", "method": "notifications/initialized"},
                {"jsonrpc": "2.0", "id": 2, "method": "ping"},
            ]
            done = subprocess.run([sys.executable, "-B", str(root / "scripts" / "modelwarden_mcp.py")], cwd=root, env=env,
                                  input="\n".join(json.dumps(m) for m in messages) + "\n", capture_output=True, text=True, timeout=20)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(done.stderr, "")
        lines = [json.loads(line) for line in done.stdout.splitlines() if line.strip()]
        self.assertEqual(lines[0]["id"], 1, "the initialize result comes before any notice")
        self.assertEqual(lines[0]["result"]["capabilities"]["logging"], {})
        hint = LAUNCHER_REASON_TEXT if controller._hooks_launcher_unproven() else "enable it again"
        self.assertIn(hint, lines[0]["result"]["instructions"])
        self.assertIn(2, [line.get("id") for line in lines])


if __name__ == "__main__":
    unittest.main()
