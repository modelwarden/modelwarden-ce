#!/usr/bin/env python3
"""Safety checks for the portable package-local endpoint default."""

from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock


PLUGIN_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PLUGIN_DIR / "scripts"))
import modelwarden_defaults as defaults  # noqa: E402


class PackagedDefaultsTests(unittest.TestCase):
    def test_valid_downloaded_endpoint_is_used(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "modelwarden-defaults.json"
            path.write_text(
                json.dumps({"schema_version": 1, "base_url": "https://proxy.example:43817"}),
                encoding="utf-8",
            )
            if os.name != "nt":
                os.chmod(path, 0o644)
            with mock.patch.object(defaults, "DEFAULTS_PATH", path):
                self.assertEqual(defaults.packaged_base_url(), "https://proxy.example:43817")

    def test_untrusted_or_unbounded_defaults_fall_back_without_execution(self) -> None:
        invalid_values = [
            {"schema_version": 1, "base_url": "http://user:secret@proxy.example"},
            {"schema_version": 1, "base_url": "http://proxy.example/?token=value"},
            {"schema_version": 1, "base_url": "http://proxy.example/$(touch marker)"},
            {"schema_version": 2, "base_url": "https://proxy.example"},
            {"schema_version": 1, "base_url": "https://proxy.example", "extra": True},
        ]
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "modelwarden-defaults.json"
            for value in invalid_values:
                path.write_text(json.dumps(value), encoding="utf-8")
                with mock.patch.object(defaults, "DEFAULTS_PATH", path):
                    self.assertEqual(defaults.packaged_base_url(), defaults.FALLBACK_BASE_URL)
            path.write_bytes(b"x" * (defaults.MAX_DEFAULTS_BYTES + 1))
            with mock.patch.object(defaults, "DEFAULTS_PATH", path):
                self.assertEqual(defaults.packaged_base_url(), defaults.FALLBACK_BASE_URL)


if __name__ == "__main__":
    unittest.main()
