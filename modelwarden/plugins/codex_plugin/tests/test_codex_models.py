#!/usr/bin/env python3
"""Offline fake-peer controls for the native ModelWarden Codex catalog writer."""

from __future__ import annotations

import json
import copy
import importlib.util
import os
import re
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit
from unittest import mock


PLUGIN_DIR = Path(__file__).resolve().parents[1]
SCRIPT = PLUGIN_DIR / "scripts" / "modelwarden-codex-models.py"
sys.path.insert(0, str(PLUGIN_DIR / "scripts"))
API_KEY = "fixture-catalog-key"
QUOTED_API_KEY = 'fixture-"quoted"\\credential'
MODULE_SPEC = importlib.util.spec_from_file_location("codex_models", SCRIPT)
assert MODULE_SPEC is not None and MODULE_SPEC.loader is not None
CODEX_MODELS = importlib.util.module_from_spec(MODULE_SPEC)
MODULE_SPEC.loader.exec_module(CODEX_MODELS)

# Codex Windows port (ADO Run 67): the standalone catalog writer takes a folder lock, which needs fcntl, so it refuses
# on native Windows ("catalog output cannot be locked on this platform"); its writing rows skip there, keyed on the
# writer's own lock primitive. test_without_fcntl_the_catalog_write_refuses_and_writes_nothing asserts the refusal.
FOLDER_LOCK = unittest.skipIf(CODEX_MODELS.fcntl is None, "the standalone catalog writer refuses here: no folder lock")

_BASE_INSTRUCTIONS = (
    "You are Codex, a coding agent running in the Codex CLI. "
    "Follow the user's instructions and safety policies."
)


def native_model(slug: str) -> dict[str, object]:
    return {
        "additional_speed_tiers": [],
        "apply_patch_tool_type": "freeform",
        "auto_compact_token_limit": None,
        "auto_review_model_override": None,
        "availability_nux": None,
        "base_instructions": _BASE_INSTRUCTIONS,
        "comp_hash": f"modelwarden:{slug}:272000",
        "context_window": 272000,
        "default_reasoning_level": "medium",
        "default_reasoning_summary": "auto",
        "default_service_tier": None,
        "default_verbosity": "medium",
        "description": f"Fixture {slug} model",
        "display_name": slug,
        "effective_context_window_percent": 95,
        "experimental_supported_tools": [],
        "include_skills_usage_instructions": False,
        "input_modalities": ["text"],
        "max_context_window": 272000,
        "model_messages": None,
        "multi_agent_version": "v2",
        "priority": 1 if slug == "general" else 2,
        "service_tiers": [],
        "shell_type": "shell_command",
        "slug": slug,
        "support_verbosity": True,
        "supported_in_api": True,
        "supported_reasoning_levels": [
            {"effort": "off", "description": "No additional reasoning"},
            {"effort": "low", "description": "Fast responses"},
            {"effort": "medium", "description": "Balanced reasoning"},
            {"effort": "high", "description": "Deeper reasoning"},
            {"effort": "xhigh", "description": "Extra reasoning"},
        ],
        "supports_image_detail_original": False,
        "supports_parallel_tool_calls": True,
        "supports_reasoning_summaries": True,
        "supports_reasoning_summary_parameter": True,
        "supports_search_tool": False,
        "tool_mode": None,
        "truncation_policy": {"limit": 10000, "mode": "tokens"},
        "upgrade": None,
        "use_responses_lite": False,
        "visibility": "list",
        "web_search_tool_type": "text",
    }


def valid_payload() -> dict[str, object]:
    native = [native_model("deep"), native_model("general")]
    data = [
        {"id": "deep", "object": "model"},
        {"id": "general", "object": "model"},
    ]
    return {"object": "list", "data": data, "models": native}


def nonreasoning_model(slug: str) -> dict[str, object]:
    model = native_model(slug)
    model.update(
        {
            "context_window": 0,
            "max_context_window": 0,
            "default_reasoning_level": None,
            "default_reasoning_summary": "none",
            "default_verbosity": None,
            "supported_reasoning_levels": [],
            "supports_reasoning_summaries": False,
            "supports_reasoning_summary_parameter": False,
            "support_verbosity": False,
        }
    )
    return model


def hidden_api_payload() -> dict[str, object]:
    """Explicit synthetic public-API hidden row; no helper name-based policy."""
    payload = valid_payload()
    hidden = native_model("gpt-5.6-luna")
    hidden["visibility"] = "hide"
    payload["models"].append(hidden)
    payload["data"].append({"id": hidden["slug"], "object": "model"})
    return payload


class FixtureHandler(BaseHTTPRequestHandler):
    payload: object = valid_payload()
    status = 200
    location = "https://untrusted.invalid/v1/models"
    oversized = False
    slow_mode: str | None = None
    client_auth: str | None = None
    requests: list[tuple[str, str | None]] = []

    def log_message(self, *_args: object) -> None:
        return

    def do_GET(self) -> None:  # noqa: N802 - stdlib handler protocol
        parsed = urlsplit(self.path)
        type(self).requests.append((parsed.path, self.headers.get("Authorization")))
        if parsed.path != "/v1/models":
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if type(self).slow_mode == "header":
            wire = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}"
            for byte in wire:
                try:
                    self.connection.sendall(bytes([byte]))
                except (BrokenPipeError, ConnectionResetError, OSError):
                    return
                time.sleep(0.04)
            return
        if type(self).slow_mode == "body":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", "2")
            self.end_headers()
            try:
                self.wfile.write(b"{")
                self.wfile.flush()
                time.sleep(1.0)
                self.wfile.write(b"}")
                self.wfile.flush()
            except (BrokenPipeError, ConnectionResetError, OSError):
                return
            return
        if type(self).status in {301, 302, 303, 307, 308}:
            self.send_response(type(self).status)
            self.send_header("Location", type(self).location)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if type(self).oversized:
            body = b"{" + b"x" * (1024 * 1024 + 32)
        elif isinstance(type(self).payload, bytes):
            body = type(self).payload
        else:
            body = json.dumps(type(self).payload).encode("utf-8")
        self.send_response(type(self).status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        if type(self).client_auth is not None:
            self.send_header("X-ModelWarden-Client-Auth", type(self).client_auth)
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            return


class CodexModelsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.httpd = ThreadingHTTPServer(("127.0.0.1", 0), FixtureHandler)
        cls.thread = threading.Thread(target=cls.httpd.serve_forever, daemon=True)
        cls.thread.start()
        cls.base_url = f"http://127.0.0.1:{cls.httpd.server_port}"

    @classmethod
    def tearDownClass(cls) -> None:
        cls.httpd.shutdown()
        cls.httpd.server_close()
        cls.thread.join(timeout=2)

    def setUp(self) -> None:
        FixtureHandler.payload = valid_payload()
        FixtureHandler.status = 200
        FixtureHandler.location = "https://untrusted.invalid/v1/models?key=" + API_KEY
        FixtureHandler.oversized = False
        FixtureHandler.slow_mode = None
        FixtureHandler.client_auth = None
        FixtureHandler.requests.clear()

    def run_tool(
        self,
        *args: str,
        home: Path | None = None,
        key: str = API_KEY,
    ) -> subprocess.CompletedProcess[str]:
        environment = os.environ.copy()
        environment["PYTHONDONTWRITEBYTECODE"] = "1"
        environment["MODELWARDEN_TEST_KEY"] = key
        if home is not None:
            environment["HOME"] = str(home)
            environment["CODEX_HOME"] = str(home / ".codex")
        return subprocess.run(
            [
                sys.executable,
                "-B",
                str(SCRIPT),
                "--base-url",
                self.base_url,
                "--api-key-env",
                "MODELWARDEN_TEST_KEY",
                *args,
            ],
            cwd=PLUGIN_DIR,
            env=environment,
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )

    def test_preview_uses_v1_models_auth_and_preserves_native_metadata(self) -> None:
        result = self.run_tool()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, "")
        self.assertNotIn(API_KEY, result.stdout)
        catalog = json.loads(result.stdout)
        self.assertEqual([item["slug"] for item in catalog["models"]], ["deep", "general"])
        self.assertEqual(catalog["models"][0]["multi_agent_version"], "v2")
        self.assertEqual(catalog["models"][0]["apply_patch_tool_type"], "freeform")
        self.assertEqual(
            [level["effort"] for level in catalog["models"][0]["supported_reasoning_levels"]],
            ["off", "low", "medium", "high", "xhigh"],
        )
        self.assertEqual(catalog["models"], [native_model("deep"), native_model("general")])
        self.assertEqual(FixtureHandler.requests, [("/v1/models", f"Bearer {API_KEY}")])

    def test_all_public_routes_and_producer_nulls_are_preserved(self) -> None:
        payload = valid_payload()
        payload["data"].append({"id": "plain", "object": "model"})
        payload["models"].append(nonreasoning_model("plain"))
        FixtureHandler.payload = payload
        result = self.run_tool()
        self.assertEqual(result.returncode, 0, result.stderr)
        catalog = json.loads(result.stdout)
        self.assertEqual([item["slug"] for item in catalog["models"]], ["deep", "general", "plain"])
        plain = catalog["models"][-1]
        self.assertEqual(plain["supported_reasoning_levels"], [])
        self.assertIsNone(plain["default_reasoning_level"])
        self.assertIsNone(plain["default_verbosity"])
        self.assertIsNone(plain["context_window"])
        self.assertIsNone(plain["max_context_window"])

    def test_server_fast_service_tier_metadata_is_preserved_without_broadening_schema(self) -> None:
        payload = valid_payload()
        for model in payload["models"]:
            model["additional_speed_tiers"] = ["fast"]
            model["service_tiers"] = [
                {
                    "id": "priority",
                    "name": "Fast",
                    "description": "Faster responses, increased usage",
                }
            ]
            model["default_service_tier"] = None
        FixtureHandler.payload = payload

        result = self.run_tool()

        self.assertEqual(result.returncode, 0, result.stderr)
        catalog = json.loads(result.stdout)
        self.assertEqual(catalog["models"][0]["additional_speed_tiers"], ["fast"])
        self.assertEqual(
            catalog["models"][0]["service_tiers"],
            [
                {
                    "id": "priority",
                    "name": "Fast",
                    "description": "Faster responses, increased usage",
                }
            ],
        )
        self.assertIsNone(catalog["models"][0]["default_service_tier"])

    def test_unknown_service_tier_metadata_is_rejected(self) -> None:
        payload = valid_payload()
        payload["models"][0]["service_tiers"] = [{"id": "premium", "name": "Premium"}]
        payload["models"][0]["default_service_tier"] = "premium"
        FixtureHandler.payload = payload

        result = self.run_tool()

        self.assertEqual(result.returncode, 2)
        self.assertIn("service_tiers", result.stderr)

    def test_fast_and_priority_metadata_must_be_advertised_as_a_pair(self) -> None:
        for additional, service_tiers in (
            (
                ["fast"],
                [],
            ),
            (
                [],
                [
                    {
                        "id": "priority",
                        "name": "Fast",
                        "description": "Faster responses, increased usage",
                    }
                ],
            ),
        ):
            with self.subTest(additional=additional, service_tiers=service_tiers):
                payload = valid_payload()
                payload["models"][0]["additional_speed_tiers"] = additional
                payload["models"][0]["service_tiers"] = service_tiers
                FixtureHandler.payload = payload
                result = self.run_tool()
                self.assertEqual(result.returncode, 2)
                self.assertIn("Fast/priority", result.stderr)

    def test_unknown_reasoning_effort_is_rejected_but_advertised_ultra_is_valid(self) -> None:
        payload = valid_payload()
        payload["models"][0]["supported_reasoning_levels"] = [
            *payload["models"][0]["supported_reasoning_levels"],
            {"effort": "max", "description": "Maximum API reasoning"},
            {"effort": "ultra", "description": "Ultra orchestration metadata"},
        ]
        FixtureHandler.payload = payload
        self.assertEqual(self.run_tool().returncode, 0)

        payload = valid_payload()
        payload["models"][0]["supported_reasoning_levels"] = [
            *payload["models"][0]["supported_reasoning_levels"],
            {"effort": "provider-secret-effort", "description": "Unsupported"},
        ]
        FixtureHandler.payload = payload
        result = self.run_tool()
        self.assertEqual(result.returncode, 2)
        self.assertIn("unsupported reasoning effort", result.stderr)

    def test_advertised_ultra_metadata_is_retained_as_literal_without_aliasing_xhigh_or_max(self) -> None:
        payload = valid_payload()
        payload["models"][0]["supported_reasoning_levels"] = [
            *payload["models"][0]["supported_reasoning_levels"],
            {"effort": "max", "description": "Maximum API reasoning"},
            {"effort": "ultra", "description": "Ultra orchestration metadata"},
        ]
        FixtureHandler.payload = payload

        result = self.run_tool()

        self.assertEqual(result.returncode, 0, result.stderr)
        levels = json.loads(result.stdout)["models"][0]["supported_reasoning_levels"]
        self.assertEqual([level["effort"] for level in levels[-2:]], ["max", "ultra"])
        self.assertNotEqual(levels[-2]["effort"], levels[-1]["effort"])

    def test_hidden_api_row_actual_producer_preserves_all_rows_metadata_and_order(self) -> None:
        payload = hidden_api_payload()
        original = copy.deepcopy(payload)
        FixtureHandler.payload = payload
        result = self.run_tool()
        self.assertEqual(result.returncode, 0, result.stderr)
        catalog = json.loads(result.stdout)
        self.assertEqual(catalog["models"], original["models"])
        self.assertEqual([m["slug"] for m in catalog["models"]], [d["id"] for d in original["data"]])
        # Source-level picker projection only; an actual stock UI run is separate.
        self.assertEqual([m["slug"] for m in catalog["models"] if m["visibility"] == "list"], ["deep", "general"])
        by_id = {m["slug"]: m for m in catalog["models"]}
        hidden = by_id["gpt-5.6-luna"]
        self.assertEqual(hidden["visibility"], "hide")
        self.assertIs(hidden["supported_in_api"], True)
        for key in ("description", "context_window", "supported_reasoning_levels", "multi_agent_version", "comp_hash"):
            self.assertEqual(hidden[key], original["models"][-1][key])
        self.assertEqual(payload, original)

    def test_gpt_named_aliases_are_not_implicitly_hidden(self) -> None:
        for slug in ("gpt-5.6-luna", "gpt-user-alias"):
            payload = valid_payload()
            payload["models"].append(native_model(slug))
            payload["data"].append({"id": slug, "object": "model"})
            FixtureHandler.payload = payload
            with self.subTest(slug=slug):
                result = self.run_tool()
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(json.loads(result.stdout)["models"], payload["models"])
                self.assertEqual([m["visibility"] for m in json.loads(result.stdout)["models"]], ["list"] * 3)

    def test_hidden_visibility_and_api_supported_scalars_remain_strict(self) -> None:
        for value in (None, False, True, 0, 1, 1.0, "", "none", "LIST", "hidden", ["hide"], {"visibility": "hide"}):
            payload = hidden_api_payload()
            payload["models"][-1]["visibility"] = value
            with self.subTest(visibility=value):
                with self.assertRaises(CODEX_MODELS.CatalogError):
                    CODEX_MODELS._validate_native_model(payload["models"][-1], 2)
                with self.assertRaises(CODEX_MODELS.CatalogError):
                    CODEX_MODELS._validate_payload(payload, API_KEY)
        for field in ("visibility", "supported_in_api"):
            payload = hidden_api_payload()
            del payload["models"][-1][field]
            with self.subTest(missing=field), self.assertRaises(CODEX_MODELS.CatalogError):
                CODEX_MODELS._validate_payload(payload, API_KEY)
        for value in (None, False, 0, 1, 1.0, "true", [], {}):
            payload = hidden_api_payload()
            payload["models"][-1]["supported_in_api"] = value
            with self.subTest(supported_in_api=value), self.assertRaises(CODEX_MODELS.CatalogError):
                CODEX_MODELS._validate_payload(payload, API_KEY)

    def test_hidden_rows_keep_generic_native_identity_order_and_private_id_guards(self) -> None:
        for mutation in ("missing_generic", "missing_native", "duplicate_generic", "duplicate_native", "generic_order", "native_order", "mismatched_id", "underscore"):
            payload = hidden_api_payload()
            if mutation == "missing_generic":
                payload["data"].pop()
            elif mutation == "missing_native":
                payload["models"].pop()
            elif mutation == "duplicate_generic":
                payload["data"].append(copy.deepcopy(payload["data"][-1]))
            elif mutation == "duplicate_native":
                payload["models"].append(copy.deepcopy(payload["models"][-1]))
            elif mutation == "generic_order":
                payload["data"].reverse()
            elif mutation == "native_order":
                payload["models"].reverse()
            elif mutation == "mismatched_id":
                payload["models"][-1]["slug"] = "different-public-alias"
            else:
                payload["models"][-1]["slug"] = payload["data"][-1]["id"] = "_hidden-private"
            with self.subTest(mutation=mutation), self.assertRaises(CODEX_MODELS.CatalogError):
                CODEX_MODELS._validate_payload(payload, API_KEY)

    def test_hidden_row_retains_schema_privacy_and_credential_rejection(self) -> None:
        payload = hidden_api_payload()
        expected = copy.deepcopy(payload["models"])
        payload["models"][-1]["diagnostic_context"] = "PRIVATE-DIAGNOSTIC-NEVER-PUBLISHED"
        payload["models"][-1]["api_key"] = API_KEY
        FixtureHandler.payload = payload
        result = self.run_tool()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)["models"], expected)
        self.assertNotIn(API_KEY, result.stdout + result.stderr)
        self.assertNotIn("PRIVATE-DIAGNOSTIC-NEVER-PUBLISHED", result.stdout)
        payload["models"][-1]["description"] = API_KEY
        rejected = self.run_tool()
        self.assertEqual(rejected.returncode, 2)
        self.assertEqual(rejected.stdout, "")
        self.assertNotIn(API_KEY, rejected.stderr)

    @FOLDER_LOCK
    def test_hidden_native_cache_merge_uses_actual_producer_and_preserves_opaque_record(self) -> None:
        result = self.run_tool()
        self.assertEqual(result.returncode, 0, result.stderr)
        producer_catalog = json.loads(result.stdout)
        record = native_model("gpt-native-hidden")
        record.update({"visibility": "hide", "include_apps_usage_instructions": True,
            "multi_agent_reasoning_effort": "ultra", "client_owned_future_metadata": {"opaque": ["retained"]}})
        cache = {"fetched_at": "fixture-time", "etag": "fixture-etag", "client_version": "0.154.0", "models": [record]}
        with tempfile.TemporaryDirectory(prefix="mw-hidden-catalog-") as directory:
            source = Path(directory) / "models_cache.json"
            source.write_text(json.dumps(cache), encoding="utf-8")
            original = source.read_bytes()
            retained = CODEX_MODELS._read_native_cache(source)
            merged, provenance = CODEX_MODELS._merge_catalogs(retained, producer_catalog, {"gpt-native-hidden": "deep"})
            self.assertEqual(merged["models"], [record, *producer_catalog["models"]])
            self.assertEqual([m["slug"] for m in merged["models"] if m["visibility"] == "list"], ["deep", "general"])
            self.assertEqual(provenance["gpt-native-hidden"], {"source": "native", "route_model": "deep"})
            output = Path(directory) / "managed-models.json"
            rendered = CODEX_MODELS._render(merged)
            CODEX_MODELS._write_atomic(output, rendered)
            self.assertEqual(output.read_bytes(), rendered)
            self.assertEqual(json.loads(output.read_text(encoding="utf-8")), merged)
            self.assertEqual(source.read_bytes(), original)
            for mapping in ({}, {"gpt-native-hidden": "missing-route"}):
                with self.subTest(mapping=mapping), self.assertRaises(CODEX_MODELS.CatalogError):
                    CODEX_MODELS._merge_catalogs(retained, producer_catalog, mapping)
            duplicate = copy.deepcopy(cache)
            duplicate["models"].append(copy.deepcopy(record))
            with self.assertRaises(CODEX_MODELS.CatalogError):
                CODEX_MODELS._validate_native_cache(duplicate)
            collision = copy.deepcopy(cache)
            collision["models"][0]["slug"] = "deep"
            with self.assertRaises(CODEX_MODELS.CatalogError):
                CODEX_MODELS._merge_catalogs(collision, producer_catalog, {"deep": "deep"})

    def test_native_cache_adapter_retains_client_specific_fields_and_route_provenance(self) -> None:
        record = native_model("gpt-6-astra")
        record.update(
            {
                "include_apps_usage_instructions": True,
                "supports_experimental_context": True,
                "multi_agent_reasoning_effort": "ultra",
                "node_repl_auto_review_required": False,
                "node_repl_disabled": False,
            }
        )
        cache = {
            "fetched_at": "fixture-time",
            "etag": "fixture-etag",
            "client_version": "0.154.0",
            "models": [record],
        }
        retained = CODEX_MODELS._validate_native_cache(cache)
        merged, provenance = CODEX_MODELS._merge_catalogs(
            retained,
            {"models": [{"slug": "deep", "supported_reasoning_levels": []}]},
            {"gpt-6-astra": "deep"},
        )
        self.assertEqual(merged["models"][0]["include_apps_usage_instructions"], True)
        self.assertEqual(merged["models"][0]["multi_agent_reasoning_effort"], "ultra")
        self.assertEqual(provenance["gpt-6-astra"], {"source": "native", "route_model": "deep"})

    def test_native_cache_merge_requires_explicit_route_mapping(self) -> None:
        cache = {
            "fetched_at": "fixture-time",
            "etag": "fixture-etag",
            "client_version": "0.154.0",
            "models": [native_model("gpt-6-astra")],
        }
        with self.assertRaises(CODEX_MODELS.CatalogError):
            CODEX_MODELS._merge_catalogs(cache, {"models": [{"slug": "deep"}]}, {})

    def test_video_capability_does_not_invalidate_the_codex_catalog(self) -> None:
        payload = valid_payload()
        payload["models"][0]["input_modalities"] = ["text", "image", "video"]
        payload["models"][1]["input_modalities"] = ["text", "video"]
        FixtureHandler.payload = payload
        result = self.run_tool()
        self.assertEqual(result.returncode, 0, result.stderr)
        catalog = json.loads(result.stdout)
        self.assertEqual(catalog["models"][0]["input_modalities"], ["text", "image"])
        self.assertEqual(catalog["models"][1]["input_modalities"], ["text"])
        self.assertEqual(payload["models"][0]["input_modalities"], ["text", "image", "video"])

    def test_multi_agent_version_accepts_null_and_rejects_unknown(self) -> None:
        payload = valid_payload()
        payload["models"][0]["multi_agent_version"] = None
        FixtureHandler.payload = payload
        result = self.run_tool()
        self.assertEqual(result.returncode, 0, result.stderr)
        catalog = json.loads(result.stdout)
        self.assertIsNone(catalog["models"][0]["multi_agent_version"])

        payload["models"][0]["multi_agent_version"] = "v3"
        FixtureHandler.payload = payload
        result = self.run_tool()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("invalid multi_agent_version", result.stderr)
        self.assertNotIn(API_KEY, result.stderr)

    def test_reasoning_capability_without_selectable_efforts_is_preserved(self) -> None:
        payload = valid_payload()
        model = payload["models"][0]
        model["default_reasoning_level"] = None
        model["supported_reasoning_levels"] = []
        FixtureHandler.payload = payload
        result = self.run_tool()
        self.assertEqual(result.returncode, 0, result.stderr)
        catalog = json.loads(result.stdout)
        self.assertTrue(catalog["models"][0]["supports_reasoning_summaries"])
        self.assertEqual(catalog["models"][0]["supported_reasoning_levels"], [])

    def test_catalog_does_not_require_general_or_deep(self) -> None:
        FixtureHandler.payload = {
            "object": "list",
            "data": [{"id": "alias", "object": "model"}],
            "models": [nonreasoning_model("alias")],
        }
        result = self.run_tool()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual([item["slug"] for item in json.loads(result.stdout)["models"]], ["alias"])

    def test_mismatched_public_records_fail(self) -> None:
        payload = valid_payload()
        payload["data"] = list(reversed(payload["data"]))
        FixtureHandler.payload = payload
        result = self.run_tool()
        self.assertEqual(result.returncode, 2)
        self.assertIn("do not match", result.stderr)

    def test_private_native_record_fails(self) -> None:
        payload = valid_payload()
        payload["models"][0]["visibility"] = "private"
        FixtureHandler.payload = payload
        result = self.run_tool()
        self.assertEqual(result.returncode, 2)
        self.assertIn("public", result.stderr)

        payload = valid_payload()
        payload["models"][0]["slug"] = "_internal"
        payload["data"][0]["id"] = "_internal"
        FixtureHandler.payload = payload
        result = self.run_tool()
        self.assertEqual(result.returncode, 2)
        self.assertIn("private", result.stderr)

    def test_nested_native_shapes_reject_unknown_fields(self) -> None:
        payload = valid_payload()
        payload["models"][0]["supported_reasoning_levels"][0]["extra"] = "secret"
        FixtureHandler.payload = payload
        result = self.run_tool()
        self.assertEqual(result.returncode, 2)
        self.assertIn("reasoning level shape", result.stderr)

        payload = valid_payload()
        payload["models"][0]["truncation_policy"]["extra"] = 1
        FixtureHandler.payload = payload
        result = self.run_tool()
        self.assertEqual(result.returncode, 2)
        self.assertIn("truncation policy shape", result.stderr)

    def test_negative_context_fails_and_legacy_zero_stays_unknown(self) -> None:
        payload = valid_payload()
        payload["models"][0]["context_window"] = -1
        FixtureHandler.payload = payload
        result = self.run_tool()
        self.assertEqual(result.returncode, 2)
        self.assertIn("negative context", result.stderr)

        payload = valid_payload()
        payload["models"][0]["context_window"] = 0
        payload["models"][0]["max_context_window"] = 0
        FixtureHandler.payload = payload
        result = self.run_tool()
        self.assertEqual(result.returncode, 0, result.stderr)
        model = json.loads(result.stdout)["models"][0]
        self.assertIsNone(model["context_window"])
        self.assertIsNone(model["max_context_window"])
        self.assertEqual(payload["models"][0]["context_window"], 0)

    def test_native_null_context_is_valid_and_noninteger_context_is_rejected(self) -> None:
        payload = valid_payload()
        payload["models"][0]["context_window"] = None
        payload["models"][0]["max_context_window"] = None
        FixtureHandler.payload = payload
        result = self.run_tool()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIsNone(json.loads(result.stdout)["models"][0]["context_window"])
        for value in (True, False, 1.5, "272000"):
            with self.subTest(value=value):
                payload = valid_payload()
                payload["models"][0]["context_window"] = value
                FixtureHandler.payload = payload
                self.assertEqual(self.run_tool().returncode, 2)

    def test_unknown_upstream_fields_are_not_written(self) -> None:
        payload = valid_payload()
        for item in payload["models"]:
            item["diagnostic_context"] = "SHOULD-NOT-REACH-CATALOG"
        FixtureHandler.payload = payload
        result = self.run_tool()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn("SHOULD-NOT-REACH-CATALOG", result.stdout)

    def test_missing_or_malformed_native_metadata_fails_without_output(self) -> None:
        payload = valid_payload()
        del payload["models"][0]["multi_agent_version"]
        FixtureHandler.payload = payload
        result = self.run_tool()
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stdout, "")
        self.assertIn("native model metadata", result.stderr)
        self.assertNotIn(API_KEY, result.stderr)

    def test_duplicate_native_metadata_fails(self) -> None:
        payload = valid_payload()
        payload["models"].append(native_model("general"))
        FixtureHandler.payload = payload
        result = self.run_tool()
        self.assertEqual(result.returncode, 2)
        self.assertIn("duplicate", result.stderr)

    def test_credential_in_supported_metadata_is_rejected_without_leak(self) -> None:
        payload = valid_payload()
        payload["models"][0]["description"] = API_KEY
        FixtureHandler.payload = payload
        result = self.run_tool()
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stdout, "")
        self.assertNotIn(API_KEY, result.stderr)

    def test_quoted_and_nested_credential_is_rejected_after_json_decoding(self) -> None:
        payload = valid_payload()
        payload["models"][0]["description"] = QUOTED_API_KEY
        payload["models"][1]["truncation_policy"]["mode"] = QUOTED_API_KEY
        FixtureHandler.payload = payload
        result = self.run_tool(key=QUOTED_API_KEY)
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stdout, "")
        self.assertNotIn(QUOTED_API_KEY, result.stderr)

    def test_redirect_is_not_followed_and_location_is_not_printed(self) -> None:
        FixtureHandler.status = 302
        result = self.run_tool()
        self.assertEqual(result.returncode, 2)
        self.assertIn("redirect", result.stderr.lower())
        self.assertNotIn(API_KEY, result.stderr)
        self.assertEqual(FixtureHandler.requests, [("/v1/models", f"Bearer {API_KEY}")])

    def test_non_ascii_api_key_is_rejected_without_traceback_or_reflection(self) -> None:
        result = self.run_tool(key="clé")

        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stdout, "")
        self.assertIn("invalid", result.stderr.lower())
        self.assertNotIn("clé", result.stderr)
        self.assertNotIn("Traceback", result.stderr)
        self.assertEqual(FixtureHandler.requests, [])

    def test_response_bound_fails_without_printing_body(self) -> None:
        FixtureHandler.oversized = True
        result = self.run_tool()
        self.assertEqual(result.returncode, 2)
        self.assertIn("response bound", result.stderr)
        self.assertEqual(result.stdout, "")

    def test_slow_headers_and_trickling_body_obey_total_deadline(self) -> None:
        for mode in ("header", "body"):
            with self.subTest(mode=mode):
                FixtureHandler.slow_mode = mode
                started = time.monotonic()
                result = self.run_tool("--timeout", "0.25")
                elapsed = time.monotonic() - started
                self.assertEqual(result.returncode, 2)
                self.assertIn("timed out", result.stderr)
                self.assertLess(elapsed, 1.5)
                FixtureHandler.slow_mode = None

    @FOLDER_LOCK
    def test_write_is_explicit_atomic_and_does_not_touch_home(self) -> None:
        with tempfile.TemporaryDirectory() as directory, tempfile.TemporaryDirectory() as home:
            output = Path(directory) / "catalog.json"
            result = self.run_tool("--write-catalog", str(output), home=Path(home))
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("wrote:", result.stdout)
            first = output.read_bytes()
            self.assertTrue(json.loads(first)["models"])
            self.assertFalse(list(Path(home).rglob("*")))
            self.assertFalse(list(Path(directory).glob(".catalog.json.*.tmp")))
            self.assertEqual(list(Path(directory).glob("catalog.json.bak-*")), [])

            unchanged = self.run_tool("--write-catalog", str(output), home=Path(home))
            self.assertEqual(unchanged.returncode, 0, unchanged.stderr)
            self.assertIn("unchanged:", unchanged.stdout)
            self.assertEqual(output.read_bytes(), first)
            self.assertEqual(list(Path(directory).glob("catalog.json.bak-*")), [])

    def test_keyless_fetch_fails_when_the_proxy_requires_a_client_key(self) -> None:
        FixtureHandler.client_auth = "required"
        with self.assertRaisesRegex(CODEX_MODELS.CatalogError, "requires a client API key"):
            CODEX_MODELS._fetch_payload_with_key(self.base_url, None, 2.0)
        payload, _ = CODEX_MODELS._fetch_payload_with_key(self.base_url, API_KEY, 2.0)
        self.assertEqual(payload["models"], valid_payload()["models"])
        for advertised in (None, "none"):
            FixtureHandler.client_auth = advertised
            with self.subTest(client_auth=advertised):
                payload, _ = CODEX_MODELS._fetch_payload_with_key(self.base_url, None, 2.0)
                self.assertEqual(payload["models"], valid_payload()["models"])

    def test_rejected_client_key_is_reported_as_such(self) -> None:
        FixtureHandler.status = 401
        FixtureHandler.client_auth = "required"
        with self.assertRaisesRegex(CODEX_MODELS.CatalogError, "rejected the client API key"):
            CODEX_MODELS._fetch_payload_with_key(self.base_url, API_KEY, 2.0)

    @FOLDER_LOCK
    def test_empty_catalog_is_rejected_and_keeps_the_last_known_good_file(self) -> None:
        # Codex refuses to start with a model_catalog_json that lists no models.
        empty = {"object": "list", "data": [], "models": []}
        with self.assertRaises(CODEX_MODELS.CatalogError):
            CODEX_MODELS._validate_payload(empty, API_KEY)
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "catalog.json"
            self.assertEqual(self.run_tool("--write-catalog", str(output)).returncode, 0)
            last_known_good = output.read_bytes()
            FixtureHandler.payload = empty
            result = self.run_tool("--write-catalog", str(output))
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("empty model catalog", result.stderr)
            self.assertEqual(output.read_bytes(), last_known_good)
            self.assertEqual(list(Path(directory).glob("catalog.json.bak-*")), [])

    @FOLDER_LOCK
    def test_replacement_makes_timestamped_backup_and_preserves_mode(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "catalog.json"
            output.write_bytes(b'{"old":true}\n')
            os.chmod(output, 0o666)
            result = self.run_tool("--write-catalog", str(output))
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("backup:", result.stdout)
            backups = list(Path(directory).glob("catalog.json.bak-*"))
            self.assertEqual(len(backups), 1)
            self.assertEqual(backups[0].read_bytes(), b'{"old":true}\n')
            self.assertEqual(output.stat().st_mode & 0o777, 0o666)
            self.assertEqual(backups[0].stat().st_mode & 0o777, 0o666)
            self.assertNotEqual(output.read_bytes(), backups[0].read_bytes())
            self.assertRegex(backups[0].name, r"^catalog\.json\.bak-\d{8}T\d{6}Z(?:-\d+)?$")

    @FOLDER_LOCK
    def test_dangling_backup_collision_is_not_followed_or_overwritten(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "catalog.json"
            output.write_bytes(b'{"old":true}\n')
            canary = Path(directory) / "canary"
            canary.write_bytes(b"CANARY")
            stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
            collision = output.with_name(f"catalog.json.bak-{stamp}")
            collision.symlink_to(canary)

            result = self.run_tool("--write-catalog", str(output))
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(canary.read_bytes(), b"CANARY")
            backups = [candidate for candidate in Path(directory).glob("catalog.json.bak-*") if not candidate.is_symlink()]
            self.assertEqual(len(backups), 1)
            self.assertEqual(backups[0].read_bytes(), b'{"old":true}\n')
            self.assertTrue(collision.is_symlink())

    def test_without_fcntl_the_catalog_write_refuses_and_writes_nothing(self) -> None:
        # The refusal itself, on every platform (native Windows has no fcntl; elsewhere it is taken away).
        with tempfile.TemporaryDirectory() as directory, mock.patch.object(CODEX_MODELS, "fcntl", None):
            output = Path(directory) / "catalog.json"
            with self.assertRaises(CODEX_MODELS.CatalogError) as raised:
                CODEX_MODELS._write_atomic(output, b"new catalog")
            self.assertIn("cannot be locked on this platform", str(raised.exception))
            self.assertEqual(list(Path(directory).iterdir()), [])

    @FOLDER_LOCK
    def test_concurrent_destination_create_is_not_clobbered(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "catalog.json"
            original_temporary = CODEX_MODELS._write_temporary

            def create_destination_then_write(path: Path, rendered: bytes, mode: int) -> Path:
                output.write_bytes(b"CONCURRENT_EDIT")
                return original_temporary(path, rendered, mode)

            with mock.patch.object(
                    CODEX_MODELS,
                    "_write_temporary",
                    side_effect=create_destination_then_write,
                ):
                with self.assertRaises(CODEX_MODELS.CatalogError):
                    CODEX_MODELS._write_atomic(output, b"new catalog")
            self.assertEqual(output.read_bytes(), b"CONCURRENT_EDIT")
            self.assertEqual(list(Path(directory).glob("catalog.json.bak-*")), [])

    @FOLDER_LOCK
    def test_concurrent_destination_create_at_publish_is_not_clobbered(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "catalog.json"
            original_link = CODEX_MODELS.os.link

            def create_destination_then_link(
                source: Path, destination: Path, **kwargs: object
            ) -> object:
                output.write_bytes(b"CONCURRENT_PUBLISH")
                return original_link(source, destination, **kwargs)

            with mock.patch.object(
                CODEX_MODELS.os,
                "link",
                side_effect=create_destination_then_link,
            ):
                with self.assertRaises(CODEX_MODELS.CatalogError):
                    CODEX_MODELS._write_atomic(output, b"new catalog")
            self.assertEqual(output.read_bytes(), b"CONCURRENT_PUBLISH")
            self.assertEqual(list(Path(directory).glob("catalog.json.bak-*")), [])
            self.assertEqual(list(Path(directory).glob(".catalog.json.*.tmp")), [])

    def test_expected_destination_snapshot_rejects_stale_controller_publication(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "catalog.json"
            output.write_bytes(b"ORIGINAL")
            expected = CODEX_MODELS._destination_snapshot(output)
            output.write_bytes(b"EXTERNAL")

            with self.assertRaises(CODEX_MODELS.CatalogError):
                CODEX_MODELS._write_atomic(
                    output,
                    b"NEW",
                    expected=expected,
                    expected_exists=True,
                )
            self.assertEqual(output.read_bytes(), b"EXTERNAL")
            self.assertEqual(list(Path(directory).glob("catalog.json.bak-*")), [])

    def test_invalid_refresh_leaves_existing_file_and_backup_untouched(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "catalog.json"
            original = b'{"keep":"original"}\n'
            output.write_bytes(original)
            payload = valid_payload()
            payload["models"][0]["supported_reasoning_levels"] = [
                {"effort": "medium", "description": "one"},
                {"effort": "medium", "description": "duplicate"},
            ]
            FixtureHandler.payload = payload
            result = self.run_tool("--write-catalog", str(output))
            self.assertEqual(result.returncode, 2)
            self.assertEqual(output.read_bytes(), original)
            self.assertEqual(list(Path(directory).glob("catalog.json.bak-*")), [])


if __name__ == "__main__":
    unittest.main()
