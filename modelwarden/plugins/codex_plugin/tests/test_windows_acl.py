#!/usr/bin/env python3
"""Codex Windows port, D6 (plan .dossier/plans/codex-hooks-windows.md; Sieve's ruling #26031): on Windows the hook
and the controller trust a hooks-mode file by its owner and DACL, read from the open handle, instead of POSIX mode
bits (ADO Run 62: `st_mode & 0o022` rejected every writable file there).

- ``WindowsAclRule`` and ``WindowsAttributes``: the pure decision, every row on every platform.
- ``SimulatedWindows*``: the three hook sites and the controller with the platform predicate set and the ctypes
  reader replaced by fixtures; real files, real descriptors.
- ``NativeWindows``: the ctypes reader on real NTFS files (Windows only; skipped elsewhere with the reason): fresh
  files pass, an added Everyone:(W) or Users:(R) is refused, and a link or junction is refused."""

from __future__ import annotations

import contextlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
import uuid
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

TESTS_DIR = Path(__file__).resolve().parent
PLUGIN_DIR = TESTS_DIR.parent
sys.path.insert(0, str(PLUGIN_DIR / "scripts"))
sys.path.insert(0, str(PLUGIN_DIR / "hooks"))

import modelwarden_codex as controller  # noqa: E402
import modelwarden_hook as hook  # noqa: E402

USER = "S-1-5-21-1000-2000-3000-1001"
OTHER = "S-1-5-21-1000-2000-3000-1002"
SYSTEM, ADMINS, EVERYONE, USERS, AUTH_USERS = "S-1-5-18", "S-1-5-32-544", "S-1-1-0", "S-1-5-32-545", "S-1-5-11"
FULL, INHERITED, INHERIT_ONLY = 0x1F01FF, 0x10, 0x08 | 0x01 | 0x02
ICACLS_W, ICACLS_R, ICACLS_M = 0x100116, 0x120089, 0x1301BF  # icacls (W), (R), (M)
DEFAULT = [(0, INHERITED, FULL, USER), (0, INHERITED, FULL, SYSTEM), (0, INHERITED, FULL, ADMINS)]


def rule(aces, *, owner=USER, private=False, name="hooks.json", folder=False):
    # `folder` is passed only for folders, so the file rows go through the default the file callers use.
    kind = {"folder": True} if folder else {}
    return hook.windows_acl_refusal(name, owner, aces, USER, private=private, **kind)


class WindowsAclRule(unittest.TestCase):
    def test_a_profile_file_passes_as_state_and_as_secret(self):
        self.assertIsNone(rule(DEFAULT))
        self.assertIsNone(rule(DEFAULT, private=True))

    def test_owner_set_is_this_user_or_administrators(self):
        self.assertIsNone(rule(DEFAULT, owner=ADMINS))
        for owner in (OTHER, SYSTEM, EVERYONE):
            with self.subTest(owner=owner):
                self.assertEqual(rule(DEFAULT, owner=owner), f"hooks.json is owned by {owner}, not by this user ({USER})")

    def test_a_null_dacl_is_refused(self):
        self.assertEqual(rule(None), "hooks.json has a NULL DACL, which gives everyone full access")

    def test_everyone_write_on_the_state_is_refused_naming_the_sid_and_right(self):
        self.assertEqual(rule(DEFAULT + [(0, 0, ICACLS_W, EVERYONE)]), f"hooks.json grants FILE_WRITE_DATA to {EVERYONE}")

    def test_users_read_is_refused_on_a_secret_only(self):
        aces = DEFAULT + [(0, 0, ICACLS_R, USERS)]
        self.assertEqual(rule(aces, private=True, name="hooks-client-key"),
                         f"hooks-client-key grants FILE_READ_DATA to {USERS}")
        self.assertIsNone(rule(aces))

    def test_authenticated_users_modify_is_refused(self):
        self.assertIn(AUTH_USERS, rule(DEFAULT + [(0, INHERITED, ICACLS_M, AUTH_USERS)]))

    # Sieve #26031's lists, written out here (not read from the hook), so a right dropped there fails here.
    WRITE_RIGHTS = ((0x2, "FILE_WRITE_DATA"), (0x4, "FILE_APPEND_DATA"), (0x10000, "DELETE"), (0x40000, "WRITE_DAC"),
                    (0x80000, "WRITE_OWNER"), (0x2000000, "MAXIMUM_ALLOWED"), (0x10000000, "GENERIC_ALL"),
                    (0x40000000, "GENERIC_WRITE"))
    READ_RIGHTS = ((0x1, "FILE_READ_DATA"), (0x80000000, "GENERIC_READ"))

    def test_each_write_class_right_alone_is_refused(self):
        for bit, name in self.WRITE_RIGHTS:
            with self.subTest(right=name):
                self.assertEqual(rule(DEFAULT + [(0, 0, bit, OTHER)]), f"hooks.json grants {name} to {OTHER}")

    def test_each_read_right_is_refused_on_a_secret(self):
        for bit, name in self.READ_RIGHTS:
            with self.subTest(right=name):
                self.assertEqual(rule(DEFAULT + [(0, 0, bit, OTHER)], private=True), f"hooks.json grants {name} to {OTHER}")
                self.assertIsNone(rule(DEFAULT + [(0, 0, bit, OTHER)]))

    def test_rights_that_change_nothing_readable_or_written_pass(self):
        # READ_CONTROL, SYNCHRONIZE, FILE_READ_EA, FILE_WRITE_EA, FILE_EXECUTE, FILE_READ_ATTRIBUTES, FILE_WRITE_ATTRIBUTES
        for bit in (0x20000, 0x100000, 0x8, 0x10, 0x20, 0x80, 0x100):
            with self.subTest(bit=hex(bit)):
                self.assertIsNone(rule(DEFAULT + [(0, 0, bit, EVERYONE)], private=True))

    def test_inherit_only_and_deny_entries_do_not_apply(self):
        self.assertIsNone(rule(DEFAULT + [(0, INHERIT_ONLY | 0x08, FULL, EVERYONE)], private=True))
        self.assertIsNone(rule([(1, 0, FULL, EVERYONE)] + DEFAULT, private=True))

    def test_trusted_sids_may_hold_any_right(self):
        self.assertIsNone(rule([(0, 0, 0xFFFFFFFF, sid) for sid in (USER, SYSTEM, ADMINS)], private=True))

    def test_any_other_entry_type_is_refused_even_inherit_only_or_for_this_user(self):
        for ace in ((5, 0, FULL, USER), (9, INHERIT_ONLY | 0x08, 0, ""), (2, 0, 0, "")):
            with self.subTest(ace=ace):
                self.assertEqual(rule(DEFAULT + [ace]),
                                 f"hooks.json has an access entry of type {ace[0]}, which this check does not read")

    # CPython 3.13+ on Windows: os.mkdir(mode=0o700) sets D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;OW)
    # (Lib/test/test_os.py test_win32_mkdir_700); a file made inside inherits the three entries (ID). Sieve #26059.
    OWNER_RIGHTS = "S-1-3-4"
    PY313_FOLDER = [(0, 0x03, FULL, SYSTEM), (0, 0x03, FULL, ADMINS), (0, 0x03, FULL, "S-1-3-4")]
    PY313_FILE = [(0, INHERITED, FULL, SYSTEM), (0, INHERITED, FULL, ADMINS), (0, INHERITED, FULL, "S-1-3-4")]

    def test_python_313_mode_700_folders_and_their_files_pass_for_this_user_or_administrators(self):
        for aces in (self.PY313_FOLDER, self.PY313_FILE):
            for owner in (USER, ADMINS):
                with self.subTest(aces=aces[0][1], owner=owner):
                    self.assertIsNone(rule(aces, owner=owner))
                    self.assertIsNone(rule(aces, owner=owner, private=True))

    def test_the_same_dacl_owned_by_another_sid_is_refused_on_the_owner(self):
        self.assertEqual(rule(self.PY313_FILE, owner=OTHER), f"hooks.json is owned by {OTHER}, not by this user ({USER})")

    def test_owner_rights_never_hides_an_everyone_write(self):
        self.assertEqual(rule([(0, 0, FULL, self.OWNER_RIGHTS), (0, 0, ICACLS_W, EVERYONE)]),
                         f"hooks.json grants FILE_WRITE_DATA to {EVERYONE}")

    # Sieve #26065: another SID holding FILE_DELETE_CHILD on the budget folder can delete hook-budget/*.
    def test_delete_child_on_a_folder_is_refused_for_another_sid(self):
        for private in (False, True):
            with self.subTest(private=private):
                self.assertEqual(rule(DEFAULT + [(0, 0, 0x00100040, EVERYONE)], name="hook-budget", folder=True,
                                      private=private), f"hook-budget grants FILE_DELETE_CHILD to {EVERYONE}")
        self.assertIsNone(rule(DEFAULT + [(0, 0, 0x40, sid) for sid in (USER, SYSTEM, ADMINS, "S-1-3-4")],
                               folder=True, private=True))

    def test_the_same_bit_on_a_file_is_execute_and_passes(self):
        for private in (False, True):
            with self.subTest(private=private):
                self.assertIsNone(rule(DEFAULT + [(0, 0, 0x00100040, EVERYONE)], private=private))

    def test_a_deny_never_hides_a_later_allow(self):
        self.assertIn(EVERYONE, rule([(1, 0, FULL, EVERYONE), (0, 0, ICACLS_W, EVERYONE)] + DEFAULT))


class WindowsAttributes(unittest.TestCase):
    def test_a_reparse_point_is_refused_for_files_and_folders(self):
        for directory, attributes in ((False, 0x400 | 0x20), (True, 0x400 | 0x10)):
            with self.subTest(directory=directory):
                self.assertEqual(hook.windows_attributes_refusal("x", attributes, directory=directory),
                                 "x is a link or junction")

    def test_the_kind_must_match(self):
        self.assertEqual(hook.windows_attributes_refusal("x", 0x10, directory=False), "x is not a regular file")
        self.assertEqual(hook.windows_attributes_refusal("x", 0x20, directory=True), "x is not a directory")
        self.assertIsNone(hook.windows_attributes_refusal("x", 0x20, directory=False))
        self.assertIsNone(hook.windows_attributes_refusal("x", 0x10, directory=True))


@contextlib.contextmanager
def simulated_windows(security, *, opener=None, directory_refusal=None):
    """The hook on 'Windows': the predicate set, msvcrt.get_osfhandle the identity, the reader a fixture, and the
    no-reparse open a plain os.open (Linux has none of the Windows calls)."""
    def read(handle):
        if isinstance(security, BaseException):
            raise security
        return security

    opener = opener or (lambda path: os.open(path, os.O_RDONLY))
    patches = [mock.patch.object(hook, "_on_windows", return_value=True),
               mock.patch.object(hook, "windows_security", side_effect=read),
               mock.patch.object(hook, "windows_file_descriptor", side_effect=opener),
               mock.patch.dict(sys.modules, {"msvcrt": SimpleNamespace(get_osfhandle=lambda fd: fd)})]
    if directory_refusal is not None:
        patches.append(mock.patch.object(hook, "windows_directory_refusal", side_effect=directory_refusal))
    with contextlib.ExitStack() as stack:
        for patcher in patches:
            stack.enter_context(patcher)
        yield


class WindowsCase(unittest.TestCase):
    def setUp(self):
        self.home = Path(tempfile.mkdtemp(prefix="mw-d6-"))
        self.addCleanup(shutil.rmtree, self.home, True)
        self.managed = self.home / "modelwarden"
        self.managed.mkdir()
        self.env = {"CODEX_HOME": str(self.home)}

    def write(self, name, text, mode=0o666):
        path = self.managed / name
        path.write_text(text)
        path.chmod(mode)
        return path


STATE = json.dumps({"schema_version": 1, "mode": "hooks", "base_url": "http://127.0.0.1:9"})


class SimulatedWindowsHook(WindowsCase):
    def test_a_writable_state_file_with_a_profile_dacl_loads(self):
        # Red before D6: mode 0o666 is what Windows Python reports for any writable file (Run 62).
        self.write("hooks.json", STATE)
        with simulated_windows((USER, DEFAULT, USER)):
            self.assertEqual(hook.load_state(self.env)["mode"], "hooks")

    def test_an_everyone_execute_grant_on_the_state_file_still_loads(self):
        # 0x40 is FILE_EXECUTE on a file; only a folder refuses it, as FILE_DELETE_CHILD (Sieve #26065).
        self.write("hooks.json", STATE)
        with simulated_windows((USER, DEFAULT + [(0, 0, 0x00100040, EVERYONE)], USER)):
            self.assertEqual(hook.load_state(self.env)["mode"], "hooks")

    def test_a_state_file_in_a_python_313_controller_folder_loads(self):
        self.write("hooks.json", STATE)
        with simulated_windows((USER, WindowsAclRule.PY313_FILE, USER)):
            self.assertEqual(hook.load_state(self.env)["mode"], "hooks")

    def test_everyone_write_on_the_state_denies_with_the_reason(self):
        self.write("hooks.json", STATE, 0o600)
        with simulated_windows((USER, DEFAULT + [(0, 0, ICACLS_W, EVERYONE)], USER)):
            with self.assertRaisesRegex(hook.HookFailure, f"hooks.json grants FILE_WRITE_DATA to {EVERYONE}"):
                hook.load_state(self.env)

    def test_users_read_on_the_key_is_refused(self):
        self.write("hooks-client-key", "mw-test-key\n", 0o600)
        with simulated_windows((USER, DEFAULT + [(0, 0, ICACLS_R, USERS)], USER)):
            with self.assertRaisesRegex(hook.HookFailure, f"grants FILE_READ_DATA to {USERS}"):
                hook.client_key(self.env)
        with simulated_windows((USER, DEFAULT, USER)):
            self.assertEqual(hook.client_key(self.env), "mw-test-key")

    def test_an_unreadable_owner_or_dacl_refuses(self):
        self.write("hooks.json", STATE)
        with simulated_windows(OSError(5, "GetSecurityInfo failed")):
            with self.assertRaisesRegex(hook.HookFailure, "owner and access list could not be read"):
                hook.load_state(self.env)

    def test_without_msvcrt_the_check_refuses(self):
        self.write("hooks.json", STATE)
        with simulated_windows((USER, DEFAULT, USER)), mock.patch.dict(sys.modules, {"msvcrt": None}):
            with self.assertRaisesRegex(hook.HookFailure, "could not be read"):
                hook.load_state(self.env)

    def test_a_link_is_refused_and_an_open_failure_reads_as_unreadable(self):
        self.write("hooks.json", STATE)

        def link(path):
            raise hook.HookFailure(f"{path.name} is a link or junction")

        with simulated_windows((USER, DEFAULT, USER), opener=link):
            with self.assertRaisesRegex(hook.HookFailure, "hooks.json is a link or junction"):
                hook.load_state(self.env)

        def denied(path):
            raise PermissionError(5, "denied")

        with simulated_windows((USER, DEFAULT, USER), opener=denied):
            with self.assertRaisesRegex(hook.HookFailure, "hooks.json is unreadable"):
                hook.load_state(self.env)

    def test_the_folder_check_reads_its_dacl_as_a_folder(self):
        loose = DEFAULT + [(0, 0, 0x40, OTHER)]
        with mock.patch.object(hook, "windows_open", return_value=7), \
                mock.patch.object(hook, "windows_close") as closed, \
                mock.patch.object(hook, "windows_security", return_value=(USER, loose, USER)):
            self.assertEqual(hook.windows_directory_refusal(Path("hook-budget"), private=True),
                             f"hook-budget grants FILE_DELETE_CHILD to {OTHER}")
        closed.assert_called_once_with(7)

    def test_the_budget_folder_is_checked_by_its_dacl(self):
        with simulated_windows((USER, DEFAULT, USER), directory_refusal=lambda path, private: "loose"):
            self.assertFalse(hook.write_hook_budget(self.env, "s1", 1234))
        self.assertEqual(list((self.managed / hook.HOOK_BUDGET_DIR).iterdir()), [])
        seen = []
        with simulated_windows((USER, DEFAULT, USER),
                               directory_refusal=lambda path, private: seen.append((path.name, private))):
            self.assertTrue(hook.write_hook_budget(self.env, "s1", 1234))
            self.assertEqual(hook.read_hook_budget(self.env, "s1"), 1234)
        self.assertEqual(seen, [(hook.HOOK_BUDGET_DIR, True)])

    def test_the_transcript_is_read_only_when_this_user_or_administrators_own_it(self):
        line = {"type": "response_item", "payload": {"type": "message", "id": "m", "role": "user",
                "content": [{"type": "input_text", "text": "hello"}],
                "internal_chat_message_metadata_passthrough": {"turn_id": "t", "content_item_kinds": ["user.text"]}}}
        path = self.write("rollout.jsonl", json.dumps(line) + "\n")
        for owner, count in ((USER, 1), (ADMINS, 1), (OTHER, 0)):
            with self.subTest(owner=owner), simulated_windows((owner, [(0, 0, FULL, EVERYONE)], USER)):
                self.assertEqual(len(hook.read_transcript_context(str(path))), count)
        with simulated_windows(OSError(5, "denied")):
            self.assertEqual(hook.read_transcript_context(str(path)), [])


class SimulatedWindowsController(WindowsCase):
    def controller_windows(self, security, opener=None):
        stack = contextlib.ExitStack()
        stack.enter_context(simulated_windows(security, opener=opener))
        stack.enter_context(mock.patch.object(controller, "_on_windows", return_value=True))
        stack.enter_context(mock.patch.object(controller, "_hook_rules", return_value=hook))
        return stack

    def test_the_controller_reads_with_the_hooks_rule(self):
        path = self.write("hooks.json", STATE)
        with self.controller_windows((USER, DEFAULT, USER)):
            self.assertEqual(controller._owned_file_bytes(path, 1 << 16, private=False), STATE.encode())
        with self.controller_windows((USER, DEFAULT + [(0, 0, ICACLS_W, EVERYONE)], USER)):
            with self.assertRaises(controller.ControllerError) as caught:
                controller._owned_file_bytes(path, 1 << 16, private=False)
        self.assertEqual(caught.exception.code, "state_error")
        self.assertIn(f"grants FILE_WRITE_DATA to {EVERYONE}", caught.exception.message)

    def test_missing_is_none_and_a_link_is_a_state_error(self):
        with self.controller_windows((USER, DEFAULT, USER)):
            self.assertIsNone(controller._owned_file_bytes(self.managed / "absent", 64, private=True))

        def link(path):
            raise hook.HookFailure(f"{path.name} is a link or junction")

        path = self.write("hooks-client-key", "k\n")
        with self.controller_windows((USER, DEFAULT, USER), opener=link):
            with self.assertRaises(controller.ControllerError) as caught:
                controller._owned_file_bytes(path, 64, private=True)
        self.assertIn("is a link or junction", caught.exception.message)

    def test_the_loader_uses_the_shipped_hook_and_writes_no_bytecode(self):
        # A pyc is named after the source file, so an existing one would be rewritten in place: compare times too.
        hooks_dir = PLUGIN_DIR / "hooks"
        snapshot = lambda: {str(p): p.stat().st_mtime_ns for p in hooks_dir.rglob("*")}
        before = snapshot()
        with mock.patch.object(controller, "_HOOK_RULES", None), mock.patch.object(sys, "dont_write_bytecode", False):
            rules = controller._hook_rules()
            self.assertFalse(sys.dont_write_bytecode)
        self.assertEqual(Path(rules.__file__).resolve(), (hooks_dir / "modelwarden_hook.py").resolve())
        self.assertEqual(rules.windows_acl_refusal("k", USER, DEFAULT + [(0, 0, ICACLS_R, USERS)], USER, private=True),
                         f"k grants FILE_READ_DATA to {USERS}")
        self.assertEqual(snapshot(), before)


@unittest.skipUnless(sys.platform == "win32", "the ctypes owner and DACL reader runs on native Windows only (ADO)")
class NativeWindows(unittest.TestCase):
    def setUp(self):
        self.root = Path.home() / f".mw-d6-test-{uuid.uuid4().hex[:8]}"
        self.root.mkdir()
        self.made: list[Path] = []
        self.addCleanup(self.cleanup)

    def cleanup(self):
        for path in reversed(self.made):
            if path.is_symlink() or path.is_file():
                path.unlink()
            elif path.is_dir():
                for left in path.glob(".tmp-*"):  # a budget write's temporary, if one was left
                    left.unlink()
                path.rmdir()  # a junction: removes the link only
        self.root.rmdir()

    def file(self, name, text="{}\n"):
        path = self.root / name
        path.write_bytes(text.encode())  # bytes: write_text gives "\r\n" on Windows (ADO Run 67), the hook reads bytes
        self.made.append(path)
        return path

    def icacls(self, path, grant):
        done = subprocess.run(["icacls", str(path), "/grant", grant], capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)

    def test_a_fresh_profile_file_passes_and_an_added_everyone_write_is_refused(self):
        path = self.file("hooks.json")
        self.assertEqual(hook._owned_private_text(path, 64, private=False), "{}\n")
        self.assertEqual(hook._owned_private_text(path, 64, private=True), "{}\n")
        self.icacls(path, "*S-1-1-0:(W)")
        with self.assertRaisesRegex(hook.HookFailure, "grants FILE_WRITE_DATA to S-1-1-0"):
            hook._owned_private_text(path, 64, private=False)

    def test_users_read_is_refused_on_the_key_only(self):
        path = self.file("hooks-client-key", "k\n")
        self.icacls(path, "*S-1-5-32-545:(R)")
        with self.assertRaisesRegex(hook.HookFailure, "grants FILE_READ_DATA to S-1-5-32-545"):
            hook._owned_private_text(path, 64, private=True)
        self.assertEqual(hook._owned_private_text(path, 64, private=False), "k\n")

    def test_the_reader_reports_this_user_as_owner_of_a_fresh_file(self):
        path = self.file("owner.json")
        handle = hook.windows_open(path, directory=False)
        try:
            owner, aces, user = hook.windows_security(handle)
        finally:
            hook.windows_close(handle)
        self.assertIn(owner, (user, hook.WINDOWS_SID_ADMINISTRATORS))
        self.assertTrue(aces)
        self.assertTrue(user.startswith("S-1-5-"))

    def test_files_written_by_the_controllers_own_writers_pass(self):
        # Sieve #26031 item 7, through the real creation path: _ensure_directory makes the folders with mode 0o700
        # (CPython 3.13+ gives that its own protected DACL on Windows) and _atomic_private_write the files.
        codex, managed = self.root / "codex", self.root / "codex" / "modelwarden"
        state, key = managed / "hooks.json", managed / "hooks-client-key"
        controller._ensure_directory(codex)
        self.made.append(codex)
        controller._ensure_directory(managed)
        self.made.append(managed)
        controller._atomic_private_write(state, b'{"schema_version": 1}\n', 0o600)
        self.made.append(state)
        controller._atomic_private_write(key, b"k\n", 0o600)
        self.made.append(key)
        self.assertEqual(hook._owned_private_text(state, 64, private=False), '{"schema_version": 1}\n')
        self.assertEqual(hook._owned_private_text(key, 64, private=True), "k\n")
        self.assertEqual(controller._owned_file_bytes(key, 64, private=True), b"k\n")

    def test_the_hooks_budget_round_trip_in_its_own_folder(self):
        env = {"CODEX_HOME": str(self.root / "home")}
        budget = hook.hook_budget_file(env, "s1")
        self.made += [self.root / "home", self.root / "home" / "modelwarden", budget.parent, budget]
        self.assertTrue(hook.write_hook_budget(env, "s1", 4321))
        self.assertEqual(hook.read_hook_budget(env, "s1"), 4321)

    def test_a_symbolic_link_is_refused(self):
        target = self.file("target.json")
        link = self.root / "link.json"
        try:
            os.symlink(target, link)
        except OSError as exc:
            self.skipTest(f"no symlink privilege here: {exc}")
        self.made.append(link)
        with self.assertRaisesRegex(hook.HookFailure, "link.json is a link or junction"):
            hook._owned_private_text(link, 64, private=False)

    def test_a_fresh_folder_passes_and_a_junction_is_refused(self):
        folder = self.root / "budget"
        folder.mkdir()
        self.made.append(folder)
        self.assertIsNone(hook.windows_directory_refusal(folder, private=True))
        junction = self.root / "junction"
        done = subprocess.run(["cmd", "/c", "mklink", "/J", str(junction), str(folder)], capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.made.append(junction)
        self.assertEqual(hook.windows_directory_refusal(junction, private=True), "junction is a link or junction")

    def test_a_folder_granting_everyone_delete_child_is_refused(self):
        folder = self.root / "budget-dc"
        folder.mkdir()
        self.made.append(folder)
        self.icacls(folder, "*S-1-1-0:(DC)")
        self.assertEqual(hook.windows_directory_refusal(folder, private=True),
                         "budget-dc grants FILE_DELETE_CHILD to S-1-1-0")


if __name__ == "__main__":
    unittest.main()
