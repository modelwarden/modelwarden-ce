#!/usr/bin/env python3
"""Codex Windows port, C1 (plan .dossier/plans/codex-hooks-windows.md): the win32 allow-list and the
hooks refusal (I0), a files-only status that never reads a Windows home as guarded (I5, R3), the
portable lock, the private-mode guard and the Windows sharing retry.

Every Windows branch here is SIMULATED ON LINUX through the controller's one platform predicate
(``_on_windows``) and a fake ``msvcrt``; none of it has run on Windows yet (that is Phase 0 on a
Windows VM). Everything runs against disposable CODEX_HOME folders; no Codex or proxy is started."""

from __future__ import annotations

import contextlib
import errno
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

TESTS_DIR = Path(__file__).resolve().parent
PLUGIN_DIR = TESTS_DIR.parent
sys.path.insert(0, str(PLUGIN_DIR / "scripts"))
sys.path.insert(0, str(PLUGIN_DIR / "hooks"))
sys.path.insert(0, str(TESTS_DIR))

import modelwarden_codex as controller  # noqa: E402
import modelwarden_mcp as mcp  # noqa: E402
import test_hooks_mode as fixtures  # noqa: E402  (Home-free helpers only: fake runner, entries, fake codex)

POSIX_ONLY_MODULES = ("fcntl", "termios", "pwd", "grp", "resource")


class FakeMsvcrt:
    """msvcrt's locking() as the CRT documents it; the errno for a held lock is unmeasured (Phase 0)."""

    LK_UNLCK = 0
    LK_NBLCK = 2

    def __init__(self, held_errno: int | None = None) -> None:
        self.held_errno = held_errno
        self.calls: list[tuple[int, int, int]] = []

    def locking(self, descriptor: int, mode: int, nbytes: int) -> None:
        self.calls.append((mode, nbytes, os.lseek(descriptor, 0, os.SEEK_CUR)))
        if mode == self.LK_NBLCK and self.held_errno is not None:
            raise OSError(self.held_errno, "locked")


POSIX_ONLY_OS_NAMES = ("fchmod", "lchmod", "getuid", "geteuid", "O_NOFOLLOW", "O_DIRECTORY")


@contextlib.contextmanager
def windows_runtime(fake_msvcrt: "FakeMsvcrt"):
    """Both scripts as native Windows Python sees them: no fcntl, msvcrt present, and none of the
    POSIX-only os names (os.fchmod is missing on Windows before Python 3.13)."""
    removed = {name: getattr(os, name) for name in POSIX_ONLY_OS_NAMES if hasattr(os, name)}
    patches = (
        mock.patch.object(controller, "_on_windows", return_value=True),
        mock.patch.object(controller.CATALOG, "_on_windows", return_value=True),
        mock.patch.object(controller, "fcntl", None),
        mock.patch.object(controller.CATALOG, "fcntl", None),
        mock.patch.object(controller, "msvcrt", fake_msvcrt),
    )
    with contextlib.ExitStack() as stack:
        for patcher in patches:
            stack.enter_context(patcher)
        for name in removed:
            delattr(os, name)
        try:
            yield
        finally:
            for name, value in removed.items():
                setattr(os, name, value)


def controller_error(test: unittest.TestCase, code: str, call) -> controller.ControllerError:
    with test.assertRaises(controller.ControllerError) as caught:
        call()
    test.assertEqual(caught.exception.code, code, caught.exception.message)
    return caught.exception


class ImportsWithoutPosixModules(unittest.TestCase):
    def test_the_mcp_server_and_the_controller_import_without_fcntl(self):
        # Red on 90dac8f25: the controller imported fcntl at module top, so on Windows the MCP
        # server died on import.
        program = "\n".join(
            [
                "import sys",
                "class Block:",
                "    def find_spec(self, name, path=None, target=None):",
                f"        if name in {POSIX_ONLY_MODULES!r}:",
                "            raise ImportError('blocked: ' + name)",
                "        return None",
                "sys.meta_path.insert(0, Block())",
                f"sys.path[:0] = [{str(PLUGIN_DIR / 'scripts')!r}]",
                "import modelwarden_mcp, modelwarden_codex",
                "assert modelwarden_codex.fcntl is None",
                "assert (modelwarden_codex.msvcrt is None) == (sys.platform != 'win32')",
                "print('imported')",
            ]
        )
        with tempfile.TemporaryDirectory(prefix="mw-win-import-") as home:
            done = subprocess.run(
                [sys.executable, "-I", "-B", "-c", program],
                capture_output=True,
                text=True,
                timeout=60,
                env={"PATH": os.environ.get("PATH", ""), "HOME": home},
            )
        self.assertEqual((done.returncode, done.stdout.strip()), (0, "imported"), done.stderr)


_SERVED_GUARD = None


def setUpModule() -> None:
    # As in test_hooks_mode (stale-trust A2): an enable checks the installed plugin against the proxy's served
    # table. No test here may dial a proxy (3758 is the owner's), so a fetch without a fake table fails loudly.
    global _SERVED_GUARD

    def refuse(*_args, **_kwargs):
        raise AssertionError("a test reached the plugin digest fetch without a fake served table")

    _SERVED_GUARD = mock.patch.object(controller, "_served_plugin_digest", refuse)
    _SERVED_GUARD.start()


def tearDownModule() -> None:
    if _SERVED_GUARD is not None:
        _SERVED_GUARD.stop()


class WindowsCase(unittest.TestCase):
    """The controller with its platform predicate answering Windows, and a Codex that must not start."""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="mw-win-")
        self.addCleanup(self.tmp.cleanup)
        self.home = Path(self.tmp.name) / ".codex"
        self.runner = mock.Mock(side_effect=AssertionError("no Codex is started on Windows"))
        for patcher in (
            mock.patch.object(controller, "_on_windows", return_value=True),
            mock.patch.object(controller, "_hooks_list_runner", self.runner),
            mock.patch.dict(
                os.environ,
                {"MODELWARDEN_CODEX_HOME": "", "MODELWARDEN_CODEX_BIN": "", "MODELWARDEN_CLIENT_API_KEY": ""},
            ),
        ):
            patcher.start()
            self.addCleanup(patcher.stop)

    def enable_where_hooks_run(self) -> None:
        """A home enabled on a platform whose hooks run (as from WSL or a synced folder)."""
        real_write = controller._write_config_path

        def without_folder_lock(*args, **kwargs):
            # Native Windows has no fcntl, so this POSIX-side setup write takes no folder lock (ADO Run 67)
            with mock.patch.object(controller, "_on_windows", return_value=True):
                return real_write(*args, **kwargs)

        lockless = (mock.patch.object(controller, "_write_config_path", without_folder_lock) if controller.fcntl is None
                    else contextlib.nullcontext())
        with mock.patch.object(controller, "_on_windows", return_value=False), mock.patch.object(
            controller, "_hooks_list_runner", fixtures.fake_runner(fixtures.STANDARD_ENTRIES)
        ), lockless:
            codex = fixtures.fake_codex(Path(self.tmp.name))
            root = fixtures.install_fake_plugin(self.home)
            fixtures.serve_plugin(
                self, {"plugin_version": fixtures.FAKE_PLUGIN_VERSION, "files": controller._plugin_files(root)}
            )
            # TEST-NET-1, never a real proxy: the served table above is a fake.
            # Wave 4 hardening (commit b2c3cf99): non-loopback proxy addresses require https://
            # and R7-6 configures the Codex binary via MODELWARDEN_CODEX_BIN, not caller codex_bin.
            with mock.patch.dict(os.environ, {"MODELWARDEN_CODEX_BIN": codex}):
                enabled = controller.hooks_mode(mode="hooks", codex_home=self.home, base_url="https://192.0.2.1:9")
                self.assertTrue(enabled["hooks_enabled"])
                control = controller.hooks_mode(mode="status", codex_home=self.home)
                self.assertTrue(control["hooks_enabled"], "control: the same files read as guarded where hooks run")


class WindowsAllowList(WindowsCase):
    def test_every_profile_action_refuses_before_touching_the_home(self):
        calls = {
            "setup": lambda: controller.setup(model="gpt-5.5", effort="low", codex_home=self.home),
            "select": lambda: controller.select(model="gpt-5.5", effort="low", codex_home=self.home),
            "refresh": lambda: controller.refresh(codex_home=self.home),
            "status": lambda: controller.status(codex_home=self.home),
            "activate": lambda: controller.activate(codex_home=self.home),
            "deactivate": lambda: controller.deactivate(codex_home=self.home),
            "uninstall": lambda: controller.uninstall(codex_home=self.home),
        }
        for name, call in calls.items():
            with self.subTest(name):
                controller_error(self, "unsupported_platform", call)
        self.assertFalse(self.home.exists(), "nothing was created under the home")

    def test_the_background_refresh_never_starts_on_windows(self):
        state = self.home / "modelwarden" / "state.json"
        state.parent.mkdir(parents=True)
        state.write_text("{}")
        self.assertIsNone(controller.start_background_refresh(codex_home=self.home))
        with mock.patch.object(controller, "_on_windows", return_value=False), mock.patch.object(controller, "_coordinator_loop"):
            thread = controller.start_background_refresh(codex_home=self.home)
        self.assertIsNotNone(thread, "control: with a state file present, POSIX starts it")
        thread.join(5)

    def test_hooks_and_both_refuse_before_any_check_or_write(self):
        # An invalid base URL and a relative codex_bin show the refusal comes first.
        for mode in ("hooks", "both"):
            with self.subTest(mode):
                controller_error(
                    self,
                    "hooks_launcher_unproven",
                    lambda: controller.hooks_mode(mode=mode, codex_home=self.home, base_url="not a url", codex_bin="codex"),
                )
        self.assertFalse(self.home.exists(), "nothing was created under the home")
        self.runner.assert_not_called()

    def test_the_cli_reports_the_refusal_and_exits_non_zero(self):
        with mock.patch("sys.stderr") as stderr:
            code = controller.main(["--codex-home", str(self.home), "hooks-mode", "--mode", "hooks"])
        self.assertEqual(code, 2)
        printed = "".join(call.args[0] for call in stderr.write.call_args_list)
        self.assertEqual(json.loads(printed)["error"]["code"], "hooks_launcher_unproven")
        self.assertFalse(self.home.exists())

    def test_status_never_reads_a_windows_home_as_guarded(self):
        self.enable_where_hooks_run()
        status = controller.hooks_mode(mode="status", codex_home=self.home)
        self.assertEqual(
            (status["hooks_enabled"], status["launcher"], status["trust_check"], status["state_present"], status["trust_block_present"]),
            (False, "unproven", "unavailable: hooks_launcher_unproven", True, True),
        )
        self.runner.assert_not_called()

    def test_status_of_a_home_without_hooks_state_is_plain(self):
        status = controller.hooks_mode(mode="status", codex_home=self.home)
        self.assertEqual((status["hooks_enabled"], status["state_present"]), (False, False))
        self.assertNotIn("launcher", status)
        self.runner.assert_not_called()


class WindowsProxyWritePath(WindowsCase):
    def test_proxy_takes_the_hooks_off_with_windows_python(self):
        # The config rewrite goes through the catalog writer, so both modules lose fcntl and the
        # POSIX-only os names here; files read 0o666 as NTFS files do without a read-only flag.
        self.enable_where_hooks_run()
        for path in (self.home / "config.toml", self.home / "modelwarden" / "hooks.json"):
            path.chmod(0o666)
        fake = FakeMsvcrt()
        with windows_runtime(fake):
            result = controller.hooks_mode(mode="proxy", codex_home=self.home)
        self.assertEqual((result["mode"], result["hooks_enabled"], result["hooks_removed"]), ("proxy", False, True))
        self.assertNotIn(controller.HOOKS_BEGIN_MARKER, (self.home / "config.toml").read_text())
        self.assertFalse((self.home / "modelwarden" / "hooks.json").exists())
        self.assertEqual(fake.calls, [(fake.LK_NBLCK, 1, 0), (fake.LK_UNLCK, 1, 0)], "one byte at offset 0, locked then unlocked")
        backups = sorted(self.home.glob("config.toml.bak-*"))
        self.assertEqual(len(backups), 1, "the trust block's config is kept as a timestamped backup")
        self.assertIn(controller.HOOKS_BEGIN_MARKER, backups[0].read_text())

    def test_proxy_takes_the_hooks_off_in_a_shared_folder_and_a_later_private_write_is_refused(self):
        # Sieve #26193: taking hooks off is the safe direction, so no folder check refuses it, even where proxy
        # makes modelwarden\ again to hold state.lock under ADO Run 70's 3.11.9 shared-parent access list. The
        # next private write into that folder is still refused by _atomic_private_write's check (cdca02bfc).
        self.enable_where_hooks_run()
        managed = self.home / "modelwarden"
        for path in sorted(managed.iterdir()):
            path.unlink()
        managed.rmdir()  # the trust block stays in config.toml and its folder is gone, so proxy makes it
        hook = controller._hook_rules()
        reader = mock.Mock(side_effect=lambda folder, *, private: hook.windows_acl_refusal(
            folder.name, BA, ACES_311_SHARED_PARENT, USER, private=private, folder=True))
        with windows_runtime(FakeMsvcrt()), mock.patch.object(hook, "windows_directory_refusal", reader):
            result = controller.hooks_mode(mode="proxy", codex_home=self.home)
            self.assertEqual((result["mode"], result["hooks_enabled"], result["hooks_removed"]), ("proxy", False, True))
            self.assertNotIn(controller.HOOKS_BEGIN_MARKER, (self.home / "config.toml").read_text())
            self.assertEqual(sorted(p.name for p in managed.iterdir()), ["state.lock"], "proxy made the folder for its lock")
            reader.assert_not_called()
            with self.assertRaises(controller.ControllerError) as raised:
                controller._atomic_private_write(managed / "hooks-client-key", b"fixture-not-a-key\n", 0o600)
        self.assertIn("modelwarden grants FILE_READ_DATA to S-1-5-32-545", raised.exception.message)
        self.assertEqual(sorted(p.name for p in managed.iterdir()), ["state.lock"], "no key and no temporary")

    def test_status_reads_with_windows_python(self):
        self.enable_where_hooks_run()
        with windows_runtime(FakeMsvcrt()):
            status = controller.hooks_mode(mode="status", codex_home=self.home)
        self.assertEqual((status["hooks_enabled"], status["launcher"]), (False, "unproven"))

    def test_proxy_on_a_home_without_hooks_changes_nothing(self):
        with windows_runtime(FakeMsvcrt()):
            result = controller.hooks_mode(mode="proxy", codex_home=self.home)
        self.assertEqual(result["hooks_removed"], False)
        self.assertFalse(self.home.exists())


class PortableLock(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="mw-win-lock-")
        self.addCleanup(self.tmp.cleanup)
        self.lock = Path(self.tmp.name) / "managed" / "state.lock"
        windows = mock.patch.object(controller, "_on_windows", return_value=True)
        windows.start()
        self.addCleanup(windows.stop)

    def open_with(self, fake, *, blocking: bool):
        with mock.patch.object(controller, "fcntl", None), mock.patch.object(controller, "msvcrt", fake):
            return controller._open_lock(self.lock, blocking=blocking)

    def test_a_lock_held_elsewhere_reads_as_held_for_both_documented_errnos(self):
        for held in (errno.EACCES, errno.EDEADLK):
            with self.subTest(errno.errorcode[held]):
                self.assertIsNone(self.open_with(FakeMsvcrt(held), blocking=False))
                with mock.patch.object(controller, "LOCK_TIMEOUT_SECONDS", 0.05):
                    controller_error(self, "busy", lambda: self.open_with(FakeMsvcrt(held), blocking=True))

    def test_any_other_lock_failure_is_a_coordination_error(self):
        controller_error(self, "coordination_error", lambda: self.open_with(FakeMsvcrt(errno.EBADF), blocking=False))
        controller_error(self, "coordination_error", lambda: self.open_with(None, blocking=False))

    def test_a_free_lock_is_taken_on_a_regular_file(self):
        fake = FakeMsvcrt()
        descriptor = self.open_with(fake, blocking=True)
        self.assertIsNotNone(descriptor)
        os.close(descriptor)
        self.assertTrue(self.lock.is_file())
        self.assertEqual(fake.calls, [(fake.LK_NBLCK, 1, 0)])

    def test_the_catalog_lock_refuses_without_fcntl_before_opening_anything(self):
        catalog = controller.CATALOG
        with mock.patch.object(catalog, "fcntl", None), mock.patch.object(catalog.os, "open") as opened:
            with self.assertRaises(catalog.CatalogError):
                catalog._acquire_directory_lock(Path(self.tmp.name))
        opened.assert_not_called()

    @unittest.skipIf(controller.fcntl is None, "POSIX flock: this platform has no fcntl (its lock is the msvcrt rows)")
    def test_posix_keeps_flock_between_two_open_files(self):
        self.lock.parent.mkdir()
        first = os.open(self.lock, os.O_RDWR | os.O_CREAT, 0o600)
        second = os.open(self.lock, os.O_RDWR)
        try:
            self.assertTrue(controller._try_lock(first))
            self.assertFalse(controller._try_lock(second), "flock contends between open file descriptions")
            controller._unlock(first)
            self.assertTrue(controller._try_lock(second))
            controller._unlock(second)
        finally:
            os.close(first)
            os.close(second)


class PrivateModeAndSharingRetry(unittest.TestCase):
    def test_windows_sets_no_posix_mode_and_posix_sets_the_exact_mode(self):
        with mock.patch.object(controller.os, "fchmod", create=True) as fchmod:
            with mock.patch.object(controller, "_on_windows", return_value=True):
                controller._set_private_mode(7, 0o600)
            fchmod.assert_not_called()
            with mock.patch.object(controller, "_on_windows", return_value=False):
                controller._set_private_mode(7, 0o600)
            fchmod.assert_called_once_with(7, 0o600)

    def test_windows_retries_a_sharing_violation_a_bounded_number_of_times(self):
        flaky = mock.Mock(side_effect=[PermissionError(), PermissionError(), None])
        stuck = mock.Mock(side_effect=PermissionError())
        with mock.patch.object(controller, "_on_windows", return_value=True), mock.patch.object(controller.time, "sleep") as sleep:
            controller._windows_sharing_retry(flaky)
            with self.assertRaises(PermissionError):
                controller._windows_sharing_retry(stuck)
        self.assertEqual(flaky.call_count, 3)
        self.assertEqual(stuck.call_count, controller.WINDOWS_SHARING_RETRIES)
        self.assertEqual(sleep.call_count, 2 + controller.WINDOWS_SHARING_RETRIES - 1)

    def test_posix_runs_the_operation_once(self):
        stuck = mock.Mock(side_effect=PermissionError())
        with mock.patch.object(controller, "_on_windows", return_value=False), mock.patch.object(controller.time, "sleep") as sleep:
            with self.assertRaises(PermissionError):
                controller._windows_sharing_retry(stuck)
        self.assertEqual((stuck.call_count, sleep.call_count), (1, 0))

    def test_a_managed_write_retries_its_replace_on_windows(self):
        with tempfile.TemporaryDirectory(prefix="mw-win-write-") as folder:
            target = Path(folder) / "out.json"
            real_replace = os.replace
            attempts = []

            def replace(source, destination):
                attempts.append(destination)
                if len(attempts) == 1:
                    raise PermissionError("sharing violation")
                real_replace(source, destination)

            with mock.patch.object(controller, "_on_windows", return_value=True), mock.patch.object(
                controller.os, "replace", replace
            ), mock.patch.object(controller.time, "sleep"), folders_pass_off_windows():
                controller._atomic_private_write(target, b"{}", 0o600)
            self.assertEqual((target.read_bytes(), len(attempts)), (b"{}", 2))


def folders_pass_off_windows():
    """Off Windows the hook's folder reader can't open anything, so a simulated Windows write gets a protected folder;
    on Windows the real reader runs (mkdtemp's folder is protected on 3.12.4+ and 3.13)."""
    if os.name == "nt":
        return contextlib.nullcontext()
    return mock.patch.object(controller._hook_rules(), "windows_directory_refusal", return_value=None)


# ADO Run 70's acl-facts: the access lists of a .codex\modelwarden folder made by os.mkdir(mode=0o700), as
# (type, flags, mask, SID). CPython 3.11.9 under a parent that grants BUILTIN\Users inherits
# D:(A;;FA;;;BA)(A;OICIID;FA;;;BA)(A;OICIID;FA;;;SY)(A;OICIIOID;GA;;;CO)(A;OICIID;0x1200a9;;;BU)(A;CIID;LC;;;BU)
# (A;CIID;DC;;;BU); 3.12.10 and 3.13.17 make D:P(A;OICI;FA;;;OW)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA).
BA, SY, BU, OW, CO = "S-1-5-32-544", "S-1-5-18", "S-1-5-32-545", "S-1-3-4", "S-1-3-0"
USER = "S-1-5-21-1-2-3-500"
ACES_311_SHARED_PARENT = [(0, 0x00, 0x1F01FF, BA), (0, 0x13, 0x1F01FF, BA), (0, 0x13, 0x1F01FF, SY),
                          (0, 0x1B, 0x10000000, CO), (0, 0x13, 0x1200A9, BU), (0, 0x12, 0x4, BU), (0, 0x12, 0x2, BU)]
ACES_PROTECTED = [(0, 0x03, 0x1F01FF, OW), (0, 0x03, 0x1F01FF, SY), (0, 0x03, 0x1F01FF, BA)]

# The seeded sweep's alphabet (Orchestrator #26227): owners, SIDs, inheritance flags and rights a folder's DACL can carry
OTHER_USER, EVERYONE, AUTHENTICATED = "S-1-5-21-1-2-3-1001", "S-1-1-0", "S-1-5-11"
SWEEP_OWNERS = (USER, USER, BA, BA, SY, OTHER_USER)  # weighted to the two allowed owners, so the DACL rules get most cases
SWEEP_SIDS = (USER, BA, SY, BU, EVERYONE, AUTHENTICATED, OW, CO, OTHER_USER)
SWEEP_FLAGS = (0x00, 0x03, 0x10, 0x13, 0x1B, 0x08, 0x02)
SWEEP_MASKS = (0x1F01FF, 0x120089, 0x1200A9, 0x1301BF, 0x100116, 0x4, 0x2, 0x1, 0x40, 0x10000000, 0x80000000,
               0x40000000, 0x80000, 0x40000, 0x20000)


def splitmix64(seed: int):
    """A zero-dependency deterministic generator: the same seed gives the same sweep on every machine."""
    state = seed & 0xFFFFFFFFFFFFFFFF
    while True:
        state = (state + 0x9E3779B97F4A7C15) & 0xFFFFFFFFFFFFFFFF
        z = state
        z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & 0xFFFFFFFFFFFFFFFF
        z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & 0xFFFFFFFFFFFFFFFF
        yield z ^ (z >> 31)


class SharedPrivateFolder(unittest.TestCase):
    """Sieve #26173: on Windows, a private file is written only into a folder the hook's D6 reader accepts, checked
    before anything is written; a refusal names the reader's reason and leaves nothing behind."""

    def write_into(self, aces, *, windows=True):
        hook = controller._hook_rules()
        reader = mock.Mock(side_effect=lambda folder, *, private: hook.windows_acl_refusal(
            folder.name, BA, aces, USER, private=private, folder=True))
        folder = Path(self.enterContext(tempfile.TemporaryDirectory(prefix="mw-win-shared-"))) / "modelwarden"
        with mock.patch.object(controller, "_on_windows", return_value=windows), \
                mock.patch.object(hook, "windows_directory_refusal", reader):
            try:
                controller._atomic_private_write(folder / "hooks-client-key", b"fixture-not-a-key\n", 0o600)
                return folder, reader, None
            except controller.ControllerError as error:
                return folder, reader, error

    def test_a_folder_other_users_can_read_gets_no_private_file(self):
        folder, reader, error = self.write_into(ACES_311_SHARED_PARENT)
        self.assertIsNotNone(error, "the key was written into a folder BUILTIN\\Users can read")
        self.assertEqual(error.code, "state_error")
        self.assertIn("modelwarden grants FILE_READ_DATA to S-1-5-32-545", error.message)
        self.assertIn("nothing private was written", error.message)
        # Sieve #26177: D6's own reason first (the right and the SID), then the hint
        self.assertLess(error.message.index("S-1-5-32-545"), error.message.index("use 3.12.4 or newer"))
        self.assertEqual(sorted(p.name for p in folder.iterdir()), [], "no key and no temporary file")
        reader.assert_called_once_with(folder, private=True)

    def test_a_protected_folder_takes_the_file(self):
        folder, reader, error = self.write_into(ACES_PROTECTED)
        self.assertIsNone(error)
        self.assertEqual((folder / "hooks-client-key").read_bytes(), b"fixture-not-a-key\n")
        reader.assert_called_once_with(folder, private=True)

    def test_off_windows_the_reader_is_not_asked(self):
        folder, reader, error = self.write_into(ACES_311_SHARED_PARENT, windows=False)
        self.assertIsNone(error)
        self.assertTrue((folder / "hooks-client-key").is_file())
        reader.assert_not_called()

    def test_property_a_private_write_lands_exactly_when_d6_accepts_its_folder(self):
        # Orchestrator #26227 (seeded invariant test): over random owners and access lists (NULL DACL, deny entries,
        # inherit-only and generic rights included), the key lands iff the hook's own D6 rule accepts its folder, and a
        # refusal leads with D6's reason and leaves the folder empty. MW_PROPERTY_SEED / MW_PROPERTY_CASES widen it.
        seed = int(os.environ.get("MW_PROPERTY_SEED", "26173"))
        cases = int(os.environ.get("MW_PROPERTY_CASES", "300"))
        draw = splitmix64(seed)

        def pick(options):
            return options[next(draw) % len(options)]

        hook = controller._hook_rules()
        refused = 0
        for case in range(cases):
            owner = pick(SWEEP_OWNERS)
            aces = None if next(draw) % 20 == 0 else [
                (pick((0, 0, 0, 1)), pick(SWEEP_FLAGS), pick(SWEEP_MASKS) if next(draw) % 8 else next(draw) & 0xFFFFFFFF,
                 pick(SWEEP_SIDS))
                for _ in range(next(draw) % 6)
            ]
            shown = f"seed={seed} case={case} owner={owner} aces={aces}"
            expected = hook.windows_acl_refusal("modelwarden", owner, aces, USER, private=True, folder=True)
            reader = mock.Mock(side_effect=lambda folder, *, private, owner=owner, aces=aces: hook.windows_acl_refusal(
                folder.name, owner, aces, USER, private=private, folder=True))
            with tempfile.TemporaryDirectory(prefix="mw-win-sweep-") as parent:
                folder = Path(parent) / "modelwarden"
                error = None
                with mock.patch.object(controller, "_on_windows", return_value=True), \
                        mock.patch.object(hook, "windows_directory_refusal", reader):
                    try:
                        controller._atomic_private_write(folder / "hooks-client-key", b"fixture-not-a-key\n", 0o600)
                    except controller.ControllerError as raised:
                        error = raised
                left = sorted(p.name for p in folder.iterdir())
                if expected is None:
                    self.assertIsNone(error, f"{shown}: D6 accepts the folder, yet the write was refused: {error}")
                    self.assertEqual(left, ["hooks-client-key"], f"{shown}: exactly the key, no temporary")
                else:
                    refused += 1
                    self.assertIsNotNone(error, f"{shown}: D6 refuses ({expected}), yet the key was written")
                    self.assertTrue(error.message.startswith(expected), f"{shown}: D6's reason first: {error.message}")
                    self.assertEqual(left, [], f"{shown}: a refusal leaves the folder empty")
        self.assertTrue(0 < refused < cases, f"seed={seed}: the sweep must reach both outcomes ({refused}/{cases} refused)")

    @unittest.skipUnless(os.name == "nt", "a real folder access list; runs on native Windows (ADO Phase 0)")
    def test_native_a_folder_shared_with_users_is_refused_before_the_write(self):
        with tempfile.TemporaryDirectory(prefix="mw-win-shared-") as parent:
            folder = Path(parent) / "modelwarden"
            folder.mkdir(mode=0o700)
            subprocess.run(["icacls", str(folder), "/grant", "*S-1-5-32-545:(OI)(CI)(RX)"], check=True, capture_output=True)
            with self.assertRaises(controller.ControllerError) as raised:
                controller._atomic_private_write(folder / "hooks-client-key", b"fixture-not-a-key\n", 0o600)
            self.assertIn("S-1-5-32-545", raised.exception.message)
            self.assertEqual(sorted(p.name for p in folder.iterdir()), [])
            controller._atomic_private_write(Path(parent) / "own" / "hooks-client-key", b"fixture-not-a-key\n", 0o600)
            self.assertTrue((Path(parent) / "own" / "hooks-client-key").is_file(), "a protected folder takes the file")


class CatalogWriterLock(unittest.TestCase):
    def test_only_windows_skips_the_folder_lock_and_posix_still_takes_it(self):
        catalog = controller.CATALOG
        for windows, expected_locks in ((False, 1), (True, 0)):
            with self.subTest(windows=windows), tempfile.TemporaryDirectory(prefix="mw-win-cfg-") as folder:
                if not windows and catalog.fcntl is None:
                    self.skipTest("the POSIX folder lock needs fcntl; this half runs on Linux")
                target = Path(folder) / "config.toml"
                target.write_text("a = 1\n")
                snapshot = controller._snapshot_file(target, 4096)
                real_lock = catalog._acquire_directory_lock
                with mock.patch.object(controller, "_on_windows", return_value=windows), mock.patch.object(
                    catalog, "_on_windows", return_value=windows
                ), mock.patch.object(catalog, "_acquire_directory_lock", side_effect=real_lock) as lock:
                    controller._write_config_path(target, b"a = 2\n", expected=snapshot, mode=snapshot.mode)
                self.assertEqual((lock.call_count, target.read_text()), (expected_locks, "a = 2\n"))


class WindowsHomeRule(unittest.TestCase):
    def test_modelwarden_codex_home_is_refused_and_codex_home_is_used(self):
        with tempfile.TemporaryDirectory(prefix="mw-win-home-") as folder, mock.patch.object(controller, "_on_windows", return_value=True):
            with mock.patch.dict(os.environ, {"MODELWARDEN_CODEX_HOME": folder, "CODEX_HOME": folder}):
                controller_error(self, "invalid_arguments", lambda: controller._paths(None))
            with mock.patch.dict(os.environ, {"MODELWARDEN_CODEX_HOME": "", "CODEX_HOME": folder}):
                self.assertEqual(controller._paths(None).codex_home, Path(folder).absolute())
            with mock.patch.dict(os.environ, {"MODELWARDEN_CODEX_HOME": "", "CODEX_HOME": ""}):
                self.assertEqual(controller._paths(None).codex_home, (Path.home() / ".codex").absolute())

    def test_posix_still_reads_modelwarden_codex_home_first(self):
        with tempfile.TemporaryDirectory(prefix="mw-win-home-") as folder, mock.patch.object(controller, "_on_windows", return_value=False):
            with mock.patch.dict(os.environ, {"MODELWARDEN_CODEX_HOME": folder, "CODEX_HOME": "/elsewhere"}):
                self.assertEqual(controller._paths(None).codex_home, Path(folder).absolute())


class WindowsMcpTools(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="mw-win-mcp-")
        self.addCleanup(self.tmp.cleanup)
        self.home = Path(self.tmp.name) / ".codex"
        for patcher in (
            mock.patch.object(controller, "_on_windows", return_value=True),
            mock.patch.object(controller, "_hooks_list_runner", mock.Mock(side_effect=AssertionError("no Codex"))),
            mock.patch.dict(os.environ, {"CODEX_HOME": str(self.home), "MODELWARDEN_CODEX_HOME": ""}),
        ):
            patcher.start()
            self.addCleanup(patcher.stop)

    def call(self, name: str, arguments: dict) -> dict:
        response, stop = mcp._dispatch(
            {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": name, "arguments": arguments}}
        )
        self.assertFalse(stop)
        return response["result"]

    def test_only_the_hooks_mode_tool_is_listed(self):
        response, _ = mcp._dispatch({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}})
        self.assertEqual([tool["name"] for tool in response["result"]["tools"]], ["modelwarden_codex_hooks_mode"])
        with mock.patch.object(controller, "_on_windows", return_value=False):
            response, _ = mcp._dispatch({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
        self.assertEqual([tool["name"] for tool in response["result"]["tools"]], [spec["name"] for spec in mcp.TOOL_SPECS])

    def test_every_other_tool_refuses_when_called_by_name(self):
        for spec in mcp.TOOL_SPECS:
            if spec["name"] in mcp.WINDOWS_TOOL_NAMES:
                continue
            with self.subTest(spec["name"]):
                result = self.call(spec["name"], {})
                self.assertTrue(result["isError"])
                self.assertEqual(result["structuredContent"]["error"]["code"], "unsupported_platform")
        self.assertFalse(self.home.exists())

    def test_the_hooks_mode_tool_refuses_hooks_and_reports_status(self):
        for mode in ("hooks", "both"):
            with self.subTest(mode):
                result = self.call("modelwarden_codex_hooks_mode", {"mode": mode})
                self.assertEqual(result["structuredContent"]["error"]["code"], "hooks_launcher_unproven")
        status = self.call("modelwarden_codex_hooks_mode", {"mode": "status"})
        self.assertEqual((status["isError"], status["structuredContent"]["hooks_enabled"]), (False, False))
        self.assertFalse(self.home.exists())


if __name__ == "__main__":
    unittest.main()
