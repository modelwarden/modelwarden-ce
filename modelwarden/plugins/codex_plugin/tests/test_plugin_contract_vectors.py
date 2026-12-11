"""Cross-language parity tests pinning Codex (`modelwarden_hook.py`) to tests/plugin_contract_vectors.json."""

from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
PLUGIN_ROOT = TESTS_DIR.parent
MODELWARDEN_ROOT = PLUGIN_ROOT.parent.parent
VECTORS_PATH = MODELWARDEN_ROOT / "tests" / "plugin_contract_vectors.json"

hook_root = Path(os.environ.get("MW_TEST_CODEX_PLUGIN_ROOT", PLUGIN_ROOT))
sys.path.insert(0, str(hook_root / "hooks"))
import modelwarden_hook as hook  # noqa: E402


class PluginContractVectorsCodexTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.vectors = json.loads(VECTORS_PATH.read_text(encoding="utf-8"))

    def test_duration_caps(self) -> None:
        for row in self.vectors["duration_caps"]["valid"]:
            secs, err = hook.parse_session_mode_duration(row["input"])
            self.assertIsNone(err, row)
            self.assertEqual(secs, row["expected_secs"], row)
        for bad in self.vectors["duration_caps"]["invalid"]:
            secs, err = hook.parse_session_mode_duration(bad)
            self.assertIsNone(secs, bad)
            self.assertIsNotNone(err, bad)

    def test_space_form_session_mode_commands(self) -> None:
        for row in self.vectors["space_form_session_mode_commands"]["accepted"]:
            match = hook.SESSION_MODE_LINE.match(row["prompt"])
            self.assertIsNotNone(match, row["prompt"])
            self.assertEqual(match.group(1).lower().replace("_", "-"), row["command"], row["prompt"])
            self.assertEqual((match.group(2) or "").strip(), row["args"], row["prompt"])
        for bad in self.vectors["space_form_session_mode_commands"]["rejected"]:
            self.assertIsNone(hook.SESSION_MODE_LINE.match(bad), bad)

    def test_send_host_identity_opt_out(self) -> None:
        for off in self.vectors["send_host_identity_opt_out"]["disable_values"]:
            self.assertFalse(
                hook.send_host_identity_enabled({"MODELWARDEN_HOOKS_SEND_HOST_IDENTITY": off}, {}),
                off,
            )
        for on in self.vectors["send_host_identity_opt_out"]["enable_values"]:
            self.assertTrue(
                hook.send_host_identity_enabled({"MODELWARDEN_HOOKS_SEND_HOST_IDENTITY": on}, {}),
                on,
            )

    def test_wake_line(self) -> None:
        prev = os.environ.pop("MODELWARDEN_WAKE_NOTICE_REGEX", None)
        try:
            for line in self.vectors["wake_line"]["matches"]:
                self.assertFalse(hook._is_wake_line(line), f"default inert: {line}")
            os.environ["MODELWARDEN_WAKE_NOTICE_REGEX"] = self.vectors["wake_line"]["pattern"]
            for line in self.vectors["wake_line"]["matches"]:
                self.assertTrue(hook._is_wake_line(line), line)
            for line in self.vectors["wake_line"]["non_matches"]:
                self.assertFalse(hook._is_wake_line(line), line)
        finally:
            if prev is None:
                os.environ.pop("MODELWARDEN_WAKE_NOTICE_REGEX", None)
            else:
                os.environ["MODELWARDEN_WAKE_NOTICE_REGEX"] = prev

    def test_escape_records_unicode_and_idempotence(self) -> None:
        for row in self.vectors["escape_records"]:
            actual = hook.escape_records(row["input"])
            self.assertEqual(actual, row["expected"], row["input"])
            self.assertEqual(hook.escape_records(actual), actual, row["input"])

    def test_call_id_sanitization(self) -> None:
        for row in self.vectors["call_id_sanitization"]:
            actual = hook.sanitize_label(row["input"], row["max_bytes"])
            self.assertEqual(actual, row["expected"], row["input"])

    def test_destination_inspection_and_display_strip(self) -> None:
        for good in self.vectors["destination_inspection"]["comparable_true"]:
            self.assertTrue(hook.inspect_destination(good)["comparable"], good)
        for bad in self.vectors["destination_inspection"]["comparable_false"]:
            self.assertFalse(hook.inspect_destination(bad)["comparable"], bad)
        for row in self.vectors["destination_inspection"]["display_strip"]:
            self.assertEqual(hook.display_base_url(row["raw"]), row["expected"])

    @unittest.skipIf(sys.platform == "win32", "POSIX O_NOFOLLOW/FIFO test")
    def test_symlink_and_fifo_refusal_without_hanging(self) -> None:
        with tempfile.TemporaryDirectory(prefix="mw-codex-contract-") as tmp:
            root = Path(tmp)
            real = root / "real.json"
            real.write_text('{"ok":true}', encoding="utf-8")
            os.chmod(real, 0o600)
            link = root / "link.json"
            os.symlink(real, link)
            fifo = root / "pipe.json"
            os.mkfifo(fifo)

            self.assertEqual(hook._owned_private_text(real, 4096, private=True), '{"ok":true}')
            with self.assertRaises(hook.HookFailure):
                hook._owned_private_text(link, 4096, private=True)
            with self.assertRaises(hook.HookFailure):
                hook._owned_private_text(fifo, 4096, private=True)

            # codex_thread_name also refuses symlinks and FIFOs without hanging
            os.symlink(real, root / "session_index.jsonl")
            self.assertIsNone(hook.codex_thread_name({"CODEX_HOME": str(root)}, "sess-1"))
            os.unlink(root / "session_index.jsonl")
            os.mkfifo(root / "session_index.jsonl")
            self.assertIsNone(hook.codex_thread_name({"CODEX_HOME": str(root)}, "sess-1"))


if __name__ == "__main__":
    unittest.main()
