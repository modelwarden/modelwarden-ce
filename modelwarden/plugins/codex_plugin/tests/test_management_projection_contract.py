#!/usr/bin/env python3
"""Pure contract tests for management receipts and health inventory projections."""

from __future__ import annotations

import importlib.util
import sys
import unittest
from pathlib import Path


PLUGIN_DIR = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = PLUGIN_DIR / "scripts"
sys.path.insert(0, str(SCRIPTS_DIR))
MCP_SPEC = importlib.util.spec_from_file_location(
    "modelwarden_mcp_projection_contract_tests",
    SCRIPTS_DIR / "modelwarden_mcp.py",
)
assert MCP_SPEC is not None and MCP_SPEC.loader is not None
MCP_MODULE = importlib.util.module_from_spec(MCP_SPEC)
sys.modules[MCP_SPEC.name] = MCP_MODULE
MCP_SPEC.loader.exec_module(MCP_MODULE)


def valid_receipt() -> dict[str, object]:
    return {
        "action_id": "action-test-1",
        "operation": "provider_health_refresh",
        "result": "applied",
        "actor": {"kind": "admin_bearer"},
        "before_revision": None,
        "after_revision": None,
        "audit_event_id": "audit-test-1",
        "persistence": "not_committed",
        "runtime": "applied",
        "restart_required": False,
        "timestamp": 1_750_000_000,
    }


class ManagementProjectionContractTests(unittest.TestCase):
    def test_receipt_and_actor_are_closed_dtos(self) -> None:
        expected_fields = set(valid_receipt())
        projected = MCP_MODULE._project_management_receipt(
            valid_receipt(),
            "provider_health_refresh",
            expected_action_id="action-test-1",
        )
        self.assertEqual(set(projected), expected_fields)
        self.assertEqual(projected["actor"], {"kind": "admin_bearer"})

        malformed_receipts = []
        extra_receipt_field = valid_receipt()
        extra_receipt_field["unexpected"] = "value"
        malformed_receipts.append(extra_receipt_field)

        missing_receipt_field = valid_receipt()
        del missing_receipt_field["timestamp"]
        malformed_receipts.append(missing_receipt_field)

        extra_actor_field = valid_receipt()
        extra_actor_field["actor"] = {"kind": "admin_bearer", "unexpected": "value"}
        malformed_receipts.append(extra_actor_field)

        missing_actor_field = valid_receipt()
        missing_actor_field["actor"] = {}
        malformed_receipts.append(missing_actor_field)

        for receipt in malformed_receipts:
            with self.subTest(receipt=receipt):
                with self.assertRaises(MCP_MODULE.McpFailure) as raised:
                    MCP_MODULE._project_management_receipt(
                        receipt,
                        "provider_health_refresh",
                        expected_action_id="action-test-1",
                    )
                self.assertEqual(raised.exception.code, "schema_error")

    def test_health_wait_includes_uncached_configured_inline_identity(self) -> None:
        snapshot = {
            "provider_refs": ["catalog-a"],
            "routes": [
                {
                    "name": "general",
                    "bindings": [
                        {"provider_ref": "catalog-a"},
                        {"provider_ref": None},
                    ],
                }
            ],
            "health": {
                "generation": 4,
                "entries": [
                    {
                        "identity": {"kind": "catalog", "provider_ref": "catalog-a"},
                        "generation": 4,
                    }
                ],
            },
        }

        expected_keys = MCP_MODULE._health_expected_keys(snapshot)
        inline_key = ("inline", "general", 1)
        self.assertEqual(
            expected_keys,
            {("catalog", "catalog-a"), inline_key},
        )
        self.assertFalse(MCP_MODULE._health_generation_ready(snapshot, 4, expected_keys))

        snapshot["health"]["entries"].append(
            {
                "identity": {"kind": "inline", "route_name": "general", "index": 1},
                "generation": 4,
            }
        )
        self.assertTrue(MCP_MODULE._health_generation_ready(snapshot, 4, expected_keys))


if __name__ == "__main__":
    unittest.main()
