#!/usr/bin/env python3
"""Offline contract tests for the ModelWarden Codex controller.

The controller is intentionally exercised as a subprocess.  Every test gets a
disposable HOME/CODEX_HOME and the only network peer is the loopback catalog
fixture below.  In particular, these tests never invoke Codex itself and do
not rely on a ModelWarden process being installed or running.
"""

from __future__ import annotations

import json
import re
import copy
import hashlib
import importlib.util
import os
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
import tomllib
import unittest
from unittest import mock
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

try:
    import fcntl
except ImportError:  # native Windows (Codex Windows port, ADO Run 67: this file could not load there)
    fcntl = None  # type: ignore[assignment]
POSIX_FLOCK = unittest.skipIf(fcntl is None, "POSIX flock: this platform has no fcntl")


PLUGIN_DIR = Path(__file__).resolve().parents[1]
SCRIPT = PLUGIN_DIR / "scripts" / "modelwarden-codex.py"
CONTROLLER_SCRIPT = PLUGIN_DIR / "scripts" / "modelwarden_codex.py"
sys.path.insert(0, str(PLUGIN_DIR / "scripts"))
API_KEY = "controller-fixture-key"
FILE_API_KEY = "controller-file-fixture-key"

_CONTROLLER_SPEC = importlib.util.spec_from_file_location(
    "modelwarden_codex_controller_tests",
    CONTROLLER_SCRIPT,
)
assert _CONTROLLER_SPEC is not None and _CONTROLLER_SPEC.loader is not None
CONTROLLER = importlib.util.module_from_spec(_CONTROLLER_SPEC)
sys.modules[_CONTROLLER_SPEC.name] = CONTROLLER
_CONTROLLER_SPEC.loader.exec_module(CONTROLLER)


def actions_refused_here(*actions: str):
    """Codex Windows port: skip while any of these actions refuses here (the win32 allow-list, plan I0), keyed on the
    controller's own check so the row runs again once its actions are enabled there; test_windows_port asserts the
    refusal natively."""
    refused = [action for action in actions if CONTROLLER._refused_on_this_platform(action)]
    reason = f"{', '.join(refused)} refuse with unsupported_platform on native Windows (plan I0)"
    return unittest.skipIf(bool(refused), reason)

_BASE_INSTRUCTIONS = (
    "You are Codex, a coding agent running in the Codex CLI. "
    "Follow the user's instructions and safety policies."
)
_EFFORTS = ("off", "low", "medium", "high", "xhigh", "max")


def native_model(slug: str, *, description: str | None = None) -> dict[str, object]:
    """Build the current native ModelWarden model-list shape."""

    return {
        "additional_speed_tiers": [],
        "apply_patch_tool_type": "freeform",
        "auto_compact_token_limit": None,
        "auto_review_model_override": None,
        "availability_nux": None,
        "base_instructions": _BASE_INSTRUCTIONS,
        "comp_hash": f"modelwarden:{slug}:controller-fixture",
        "context_window": 272000,
        "default_reasoning_level": "medium",
        "default_reasoning_summary": "auto",
        "default_service_tier": None,
        "default_verbosity": "medium",
        "description": description or f"Fixture {slug} model",
        "display_name": slug,
        "effective_context_window_percent": 95,
        "experimental_supported_tools": [],
        "include_skills_usage_instructions": False,
        "input_modalities": ["text"],
        "max_context_window": 272000,
        "model_messages": None,
        "multi_agent_version": "v2",
        "priority": 1 if slug == "deep" else 2,
        "service_tiers": [],
        "shell_type": "shell_command",
        "slug": slug,
        "support_verbosity": True,
        "supported_in_api": True,
        "supported_reasoning_levels": [
            {"effort": effort, "description": f"Fixture {effort} reasoning"}
            for effort in _EFFORTS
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


def catalog_payload(*, description_suffix: str = "") -> dict[str, object]:
    models = [
        native_model("deep", description=f"Fixture deep model{description_suffix}"),
        native_model("general", description=f"Fixture general model{description_suffix}"),
    ]
    return {
        "object": "list",
        "data": [
            {"id": "deep", "object": "model"},
            {"id": "general", "object": "model"},
        ],
        "models": models,
    }


def hidden_api_payload(*, description_suffix: str = "") -> dict[str, object]:
    """Explicit synthetic hide catalog input, preserving ordinary public aliases."""
    payload = catalog_payload(description_suffix=description_suffix)
    hidden = native_model("gpt-5.6-luna", description=f"Fixture hidden API alias{description_suffix}")
    hidden["visibility"] = "hide"
    payload["models"].append(hidden)
    payload["data"].append({"id": hidden["slug"], "object": "model"})
    return payload


class FixtureHandler(BaseHTTPRequestHandler):
    """A bounded fake /v1/models endpoint with request accounting."""

    payload: object = catalog_payload()
    status = 200
    requests: list[tuple[str, str | None]] = []
    requests_lock = threading.Lock()
    block_requests = False
    client_auth: str | None = None
    first_request_seen = threading.Event()
    release_requests = threading.Event()

    def log_message(self, *_args: object) -> None:
        return

    @classmethod
    def reset(cls) -> None:
        with cls.requests_lock:
            cls.requests.clear()
        cls.payload = catalog_payload()
        cls.status = 200
        cls.block_requests = False
        cls.client_auth = None
        cls.first_request_seen.clear()
        cls.release_requests.set()

    @classmethod
    def request_count(cls) -> int:
        with cls.requests_lock:
            return len(cls.requests)

    def do_GET(self) -> None:  # noqa: N802 - stdlib handler protocol
        parsed = urlsplit(self.path)
        with type(self).requests_lock:
            type(self).requests.append((parsed.path, self.headers.get("Authorization")))
            first = len(type(self).requests) == 1
        if first:
            type(self).first_request_seen.set()
        if type(self).block_requests:
            type(self).release_requests.wait(timeout=8)

        if parsed.path != "/v1/models":
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if type(self).status != 200:
            body = b'{"error":"fixture catalog unavailable"}'
            self.send_response(type(self).status)
        else:
            body = json.dumps(type(self).payload).encode("utf-8")
            self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        if type(self).client_auth is not None:
            self.send_header("X-ModelWarden-Client-Auth", type(self).client_auth)
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            return


class ControllerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.httpd = ThreadingHTTPServer(("127.0.0.1", 0), FixtureHandler)
        cls.server_thread = threading.Thread(
            target=cls.httpd.serve_forever,
            name="codex-controller-fixture",
            daemon=True,
        )
        cls.server_thread.start()
        cls.base_url = f"http://127.0.0.1:{cls.httpd.server_port}"

    @classmethod
    def tearDownClass(cls) -> None:
        FixtureHandler.release_requests.set()
        cls.httpd.shutdown()
        cls.httpd.server_close()
        cls.server_thread.join(timeout=2)

    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory(prefix="mw-codex-controller-")
        self.root = Path(self.temp_dir.name)
        self.home = self.root / "home"
        self.codex_home = self.root / "codex-home"
        self.inherited_codex_home = self.root / "inherited-codex-home"
        for path in (self.home, self.codex_home, self.inherited_codex_home):
            path.mkdir(mode=0o700)
        # The managed profile is the plugin-owned config.  The native root
        # config is intentionally tracked separately by profile lifecycle
        # tests and must remain byte-identical during setup/refresh/select.
        self.config_path = self.codex_home / "modelwarden.config.toml"
        self.native_config_path = self.codex_home / "config.toml"
        FixtureHandler.reset()

    def tearDown(self) -> None:
        FixtureHandler.release_requests.set()
        self.temp_dir.cleanup()

    def run_controller(
        self,
        *args: str,
        key: str | None = API_KEY,
        key_file: Path | None = None,
        timeout: float = 10,
        extra_env: dict[str, str] | None = None,
    ) -> subprocess.CompletedProcess[str]:
        environment = os.environ.copy()
        environment.update(
            {
                "HOME": str(self.home),
                "CODEX_HOME": str(self.inherited_codex_home),
                "XDG_CONFIG_HOME": str(self.root / "xdg-config"),
                "XDG_DATA_HOME": str(self.root / "xdg-data"),
                "PYTHONDONTWRITEBYTECODE": "1",
            }
        )
        environment.pop("MODELWARDEN_CLIENT_API_KEY", None)
        environment.pop("MODELWARDEN_CLIENT_API_KEY_FILE", None)
        environment.pop("MODELWARDEN_HOOKS_SEND_HOST_IDENTITY", None)
        if key is not None:
            environment["MODELWARDEN_CLIENT_API_KEY"] = key
        if key_file is not None:
            environment["MODELWARDEN_CLIENT_API_KEY_FILE"] = str(key_file)
        environment.update(extra_env or {})
        return subprocess.run(
            [
                sys.executable,
                "-B",
                str(SCRIPT),
                "--codex-home",
                str(self.codex_home),
                "--base-url",
                self.base_url,
                *args,
            ],
            cwd=PLUGIN_DIR,
            env=environment,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )

    def controller_environment(self, *, key: str = API_KEY) -> dict[str, str]:
        environment = os.environ.copy()
        environment.update(
            {
                "HOME": str(self.home),
                "CODEX_HOME": str(self.inherited_codex_home),
                "XDG_CONFIG_HOME": str(self.root / "xdg-config"),
                "XDG_DATA_HOME": str(self.root / "xdg-data"),
                "PYTHONDONTWRITEBYTECODE": "1",
                "MODELWARDEN_CLIENT_API_KEY": key,
            }
        )
        environment.pop("MODELWARDEN_CLIENT_API_KEY_FILE", None)
        return environment

    def write_original_config(self) -> None:
        self.config_path.write_text(
            """# Existing user configuration must survive controller setup.
model = "original-model"
model_provider = "original-provider"
model_reasoning_effort = "low"
model_catalog_json = "/tmp/user-owned-catalog.json"
approval_policy = "on-request"
user_setting = "preserve-me"

[model_providers.original-provider]
name = "Existing provider"
base_url = "https://existing.invalid/v1"
wire_api = "responses"

[profiles.work]
model = "profile-model"
""",
            encoding="utf-8",
        )
        os.chmod(self.config_path, 0o600)

    def read_config(self) -> dict[str, object]:
        with self.config_path.open("rb") as stream:
            return tomllib.load(stream)

    def setup(
        self, *, interval: int = 300, extra_env: dict[str, str] | None = None
    ) -> subprocess.CompletedProcess[str]:
        return self.run_controller(
            "setup",
            "--model",
            "deep",
            "--effort",
            "xhigh",
            "--refresh-interval-seconds",
            str(interval),
            extra_env=extra_env,
        )

    def expected_identity_headers(self, *, with_host: bool = True) -> dict[str, str]:
        headers = {"x-modelwarden-client": "codex"}
        host = socket.gethostname().strip()
        if with_host and host and len(host.encode("utf-8")) <= 128 and all(" " <= c <= "~" for c in host):
            headers["x-modelwarden-host"] = host
        return headers

    def catalog_path(self, config: dict[str, object] | None = None) -> Path:
        if config is None:
            config = self.read_config()
        value = config.get("model_catalog_json")
        self.assertIsInstance(value, str)
        path = Path(value)
        return path if path.is_absolute() else self.codex_home / path

    def managed_files(self) -> list[Path]:
        return sorted(path for path in self.codex_home.rglob("*") if path.is_file())

    def state_file(self, *, old_values: tuple[str, ...] = ()) -> Path:
        candidates = []
        for path in self.managed_files():
            try:
                decoded = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, UnicodeDecodeError, json.JSONDecodeError):
                continue
            if not isinstance(decoded, dict):
                continue
            content = path.read_text(encoding="utf-8")
            if "state" in path.name.lower() or (old_values and all(value in content for value in old_values)):
                candidates.append(path)
        self.assertEqual(len(candidates), 1, f"expected one managed state file, found {candidates}")
        return candidates[0]

    def auth_helper(self, excluded: set[Path] | None = None) -> Path:
        excluded = excluded or set()
        candidates = [
            path
            for path in self.managed_files()
            if path not in excluded and path.stat().st_mode & stat.S_IXUSR
        ]
        self.assertEqual(
            len(candidates),
            1,
            f"expected one executable managed auth helper, found {candidates}",
        )
        return candidates[0]

    def assert_restrictive_tree(self, paths: list[Path]) -> None:
        for path in paths:
            self.assertTrue(path.exists(), path)
            self.assertEqual(path.stat().st_mode & 0o077, 0, path)
        for path in (self.codex_home, *[candidate for candidate in self.codex_home.rglob("*") if candidate.is_dir()]):
            self.assertEqual(path.stat().st_mode & 0o077, 0, path)

    @actions_refused_here("setup")
    def test_setup_validates_catalog_writes_provider_and_preserves_user_toml(self) -> None:
        self.write_original_config()
        before_unrelated = self.config_path.read_text(encoding="utf-8")

        result = self.setup()

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(FixtureHandler.request_count(), 1)
        self.assertEqual(FixtureHandler.requests[0], ("/v1/models", f"Bearer {API_KEY}"))
        self.assertNotIn(API_KEY, result.stdout + result.stderr)

        config = self.read_config()
        self.assertEqual(config["model"], "deep")
        self.assertEqual(config["model_provider"], "modelwarden")
        self.assertEqual(config["model_reasoning_effort"], "xhigh")
        self.assertEqual(config["approval_policy"], "on-request")
        self.assertEqual(config["user_setting"], "preserve-me")
        self.assertEqual(config["profiles"]["work"]["model"], "profile-model")  # type: ignore[index]
        self.assertEqual(config["model_catalog_json"], str(self.catalog_path(config)))

        provider = config["model_providers"]["modelwarden"]  # type: ignore[index]
        self.assertEqual(provider["wire_api"], "responses")  # type: ignore[index]
        self.assertEqual(provider["name"], "ModelWarden")  # type: ignore[index]
        self.assertIn("127.0.0.1", provider["base_url"])  # type: ignore[index]
        self.assertTrue(str(provider["base_url"]).rstrip("/").endswith("/v1"))  # type: ignore[index]

        catalog = self.catalog_path(config)
        self.assertEqual(json.loads(catalog.read_text(encoding="utf-8"))["models"][0]["slug"], "deep")
        state = self.state_file(
            old_values=("original-model", "original-provider", "low", "/tmp/user-owned-catalog.json")
        )
        helper = self.auth_helper({self.config_path, catalog, state})
        auth = provider["auth"]  # type: ignore[index]
        self.assertIsInstance(auth, dict)
        self.assertEqual(Path(auth["command"]), helper)  # type: ignore[index]
        state_data = json.loads(state.read_text(encoding="utf-8"))
        credential_path = Path(state_data["credential_path"])
        self.assertTrue(credential_path.is_file())
        self.assertEqual(credential_path.stat().st_mode & 0o077, 0)
        generated_without_credential = b"".join(
            path.read_bytes()
            for path in self.managed_files()
            if path != credential_path
        )
        self.assertNotIn(API_KEY, generated_without_credential.decode("utf-8", errors="replace"))
        self.assertIn("original-model", state.read_text(encoding="utf-8"))
        self.assertIn("original-provider", state.read_text(encoding="utf-8"))
        self.assertIn("/tmp/user-owned-catalog.json", state.read_text(encoding="utf-8"))
        self.assertTrue(helper.read_text(encoding="utf-8"))
        self.assertNotEqual(before_unrelated, self.config_path.read_text(encoding="utf-8"))
        self.assert_restrictive_tree(self.managed_files())

    @actions_refused_here("setup")
    def test_setup_writes_display_only_identity_headers(self) -> None:
        """0.4.4 (user04 S7): routed calls name the client and this machine's host."""
        result = self.setup()

        self.assertEqual(result.returncode, 0, result.stderr)
        provider = self.read_config()["model_providers"]["modelwarden"]  # type: ignore[index]
        self.assertEqual(provider["http_headers"], self.expected_identity_headers())  # type: ignore[index]
        # The headers sit in the managed provider table, nowhere else.
        text = self.config_path.read_text(encoding="utf-8")
        managed = text.split(CONTROLLER.BEGIN_MARKER, 1)[1].split(CONTROLLER.END_MARKER, 1)[0]
        self.assertEqual(text.count("x-modelwarden-client"), 1)
        self.assertIn("x-modelwarden-client", managed)

    @actions_refused_here("setup")
    def test_setup_host_identity_opt_out_by_environment_keeps_the_client(self) -> None:
        for value in ("0", "false", "NO", " off "):
            with self.subTest(value=value):
                result = self.setup(extra_env={"MODELWARDEN_HOOKS_SEND_HOST_IDENTITY": value})
                self.assertEqual(result.returncode, 0, result.stderr)
                provider = self.read_config()["model_providers"]["modelwarden"]  # type: ignore[index]
                self.assertEqual(provider["http_headers"], {"x-modelwarden-client": "codex"})  # type: ignore[index]

    @actions_refused_here("setup")
    def test_setup_host_identity_opt_out_by_hooks_state_keeps_the_client(self) -> None:
        managed = self.codex_home / "modelwarden"
        managed.mkdir(mode=0o700)
        (managed / "hooks.json").write_text(
            json.dumps({"schema_version": 1, "mode": "proxy", "send_host_identity": False}) + "\n",
            encoding="utf-8",
        )
        os.chmod(managed / "hooks.json", 0o600)

        result = self.setup()

        self.assertEqual(result.returncode, 0, result.stderr)
        provider = self.read_config()["model_providers"]["modelwarden"]  # type: ignore[index]
        self.assertEqual(provider["http_headers"], {"x-modelwarden-client": "codex"})  # type: ignore[index]

    @actions_refused_here("activate", "deactivate", "setup", "status")
    def test_rerun_setup_refreshes_identity_headers_and_active_setup_keeps_them(self) -> None:
        self.native_config_path.write_text('model = "native"\n', encoding="utf-8")
        opted_out = self.setup(extra_env={"MODELWARDEN_HOOKS_SEND_HOST_IDENTITY": "0"})
        self.assertEqual(opted_out.returncode, 0, opted_out.stderr)
        # Re-running setup (inactive profile) records the host again.
        refreshed = self.setup()
        self.assertEqual(refreshed.returncode, 0, refreshed.stderr)
        provider = self.read_config()["model_providers"]["modelwarden"]  # type: ignore[index]
        self.assertEqual(provider["http_headers"], self.expected_identity_headers())  # type: ignore[index]

        # While active, a same-value setup keeps the activated headers, so the
        # profile and the active root stay equal and status still verifies.
        self.assertEqual(self.run_controller("activate", key=None).returncode, 0)
        rerun = self.setup(extra_env={"MODELWARDEN_HOOKS_SEND_HOST_IDENTITY": "0"})
        self.assertEqual(rerun.returncode, 0, rerun.stderr)
        provider = self.read_config()["model_providers"]["modelwarden"]  # type: ignore[index]
        self.assertEqual(provider["http_headers"], self.expected_identity_headers())  # type: ignore[index]
        root = tomllib.loads(self.native_config_path.read_text(encoding="utf-8"))
        self.assertEqual(root["model_providers"]["modelwarden"]["http_headers"], self.expected_identity_headers())  # type: ignore[index]
        status = self.run_controller("status", key=None)
        self.assertEqual(status.returncode, 0, status.stderr)
        deactivated = self.run_controller("deactivate", key=None)
        self.assertEqual(deactivated.returncode, 0, deactivated.stderr)

    @actions_refused_here("refresh", "select", "setup")
    def test_profile_lifecycle_keeps_native_root_and_cache_bytes_unchanged(self) -> None:
        native_root = b'# native Codex root\nmodel = "gpt-6-astra"\napproval_policy = "on-request"\n'
        native_cache = b'{"fetched_at":"fixture","models":[{"slug":"gpt-6-astra","supported_reasoning_levels":[{"effort":"max"},{"effort":"ultra"}]}]}\n'
        self.native_config_path.write_bytes(native_root)
        self.codex_home.joinpath("models_cache.json").write_bytes(native_cache)
        os.chmod(self.native_config_path, 0o640)
        os.chmod(self.codex_home / "models_cache.json", 0o640)

        installed = self.setup()
        self.assertEqual(installed.returncode, 0, installed.stderr)
        profile = self.codex_home / "modelwarden.config.toml"
        self.assertTrue(profile.exists())
        self.assertEqual(self.native_config_path.read_bytes(), native_root)
        self.assertEqual((self.codex_home / "models_cache.json").read_bytes(), native_cache)
        self.assertEqual(self.native_config_path.stat().st_mode & 0o777, 0o640)
        self.assertEqual((self.codex_home / "models_cache.json").stat().st_mode & 0o777, 0o640)

        selected = self.run_controller("select", "--model", "deep", "--effort", "max", key=None)
        self.assertEqual(selected.returncode, 0, selected.stderr)
        refreshed = self.run_controller("refresh", "--force", key=None)
        self.assertEqual(refreshed.returncode, 0, refreshed.stderr)
        self.assertEqual(self.native_config_path.read_bytes(), native_root)
        self.assertEqual((self.codex_home / "models_cache.json").read_bytes(), native_cache)

    @actions_refused_here("activate", "deactivate", "setup", "uninstall")
    def test_activate_deactivate_restores_exact_native_bytes_and_preserves_unrelated_edits(self) -> None:
        native_root = (
            b"# native config\r\nmodel = 'gpt-6-astra'  # preserve spacing\r\n"
            b"model_provider = 'openai'\r\nmodel_reasoning_effort = 'max'\r\n"
            b"model_catalog_json = '/native/cache.json'\r\napproval_policy = 'on-request'\r\n"
        )
        self.native_config_path.write_bytes(native_root)
        native_mode = stat.S_IMODE(self.native_config_path.stat().st_mode)
        cache = self.codex_home / "models_cache.json"
        cache.write_bytes(b'{"native":true}\n')
        installed = self.setup()
        self.assertEqual(installed.returncode, 0, installed.stderr)

        activated = self.run_controller("activate", key=None)
        self.assertEqual(activated.returncode, 0, activated.stderr)
        active = tomllib.loads(self.native_config_path.read_text(encoding="utf-8"))
        self.assertEqual(active["model_provider"], "modelwarden")
        self.assertEqual(active["model"], "deep")
        active_bytes = self.native_config_path.read_bytes()
        provider_header = b"[model_providers.modelwarden]"
        provider_start = active_bytes.index(provider_header)
        self.native_config_path.write_bytes(
            active_bytes[:provider_start] + b'unrelated = "keep"\n\n' + active_bytes[provider_start:]
        )
        deactivated = self.run_controller("deactivate", key=None)
        self.assertEqual(deactivated.returncode, 0, deactivated.stderr)
        restored = tomllib.loads(self.native_config_path.read_text(encoding="utf-8"))
        self.assertEqual(restored["model"], "gpt-6-astra")
        self.assertEqual(restored["model_provider"], "openai")
        self.assertEqual(restored["model_reasoning_effort"], "max")
        self.assertEqual(restored["model_catalog_json"], "/native/cache.json")
        self.assertEqual(restored["unrelated"], "keep")
        self.assertNotEqual(self.native_config_path.read_bytes(), native_root)
        self.assertEqual(stat.S_IMODE(self.native_config_path.stat().st_mode), native_mode)
        self.assertEqual(cache.read_bytes(), b'{"native":true}\n')

        removed = self.run_controller("uninstall", key=None)
        self.assertEqual(removed.returncode, 0, removed.stderr)
        self.assertFalse((self.codex_home / "modelwarden.config.toml").exists())
        self.assertEqual(tomllib.loads(self.native_config_path.read_text(encoding="utf-8"))["unrelated"], "keep")

    @actions_refused_here("activate", "deactivate", "setup", "status")
    def test_deactivate_accepts_marker_stripped_canonicalized_root_and_restores_exact_native(self) -> None:
        native_root = (
            b"# native config\r\nmodel = 'gpt-6-astra'\r\n"
            b"model_provider = 'openai'\r\nmodel_reasoning_effort = 'max'\r\n"
            b"model_catalog_json = '/native/cache.json'\r\napproval_policy = 'on-request'\r\n\r\n"
            b"[model_providers.modelwarden-extra]\r\nname = 'Unrelated provider'\r\n"
        )
        self.native_config_path.write_bytes(native_root)
        self.assertEqual(self.setup().returncode, 0)
        self.assertEqual(self.run_controller("activate", key=None).returncode, 0)

        canonicalized = self.native_config_path.read_bytes()
        canonicalized = canonicalized.replace(
            b"# BEGIN MODELWARDEN CODEX PLUGIN (managed; use the plugin to edit)\n", b""
        )
        canonicalized = canonicalized.replace(b"# END MODELWARDEN CODEX PLUGIN\n", b"")
        canonicalized = canonicalized.replace(
            b'wire_api = "responses"\n', b'wire_api = "responses" # Codex canonicalized this line\n'
        )
        self.native_config_path.write_bytes(canonicalized)

        status = self.run_controller("status", key=None)
        self.assertEqual(status.returncode, 0, status.stderr)
        deactivated = self.run_controller("deactivate", key=None)
        self.assertEqual(deactivated.returncode, 0, deactivated.stderr)
        restored = tomllib.loads(self.native_config_path.read_text(encoding="utf-8"))
        self.assertEqual(self.native_config_path.read_bytes(), native_root)
        self.assertEqual(restored["model_providers"]["modelwarden-extra"]["name"], "Unrelated provider")  # type: ignore[index]

    @actions_refused_here("activate", "deactivate", "setup")
    def test_deactivate_preserves_provider_and_root_edits_added_while_active(self) -> None:
        self.native_config_path.write_text(
            'model = "native"\n\n[model_providers.original]\nname = "Original provider"\n',
            encoding="utf-8",
        )
        self.assertEqual(self.setup().returncode, 0)
        self.assertEqual(self.run_controller("activate", key=None).returncode, 0)

        active = self.native_config_path.read_bytes()
        original_header = b"[model_providers.original]"
        original_start = active.index(original_header)
        active = active[:original_start] + b'root_added_while_active = "keep"\n\n' + active[original_start:]
        active += b'\n[model_providers.user-added]\nname = "Added while active"\n'
        self.native_config_path.write_bytes(active)

        deactivated = self.run_controller("deactivate", key=None)

        self.assertEqual(deactivated.returncode, 0, deactivated.stderr)
        restored = tomllib.loads(self.native_config_path.read_text(encoding="utf-8"))
        self.assertEqual(restored["root_added_while_active"], "keep")
        self.assertEqual(restored["model_providers"]["original"]["name"], "Original provider")  # type: ignore[index]
        self.assertEqual(restored["model_providers"]["user-added"]["name"], "Added while active")  # type: ignore[index]

    @actions_refused_here("activate", "deactivate", "setup")
    def test_deactivate_preserves_unrelated_root_number_type_edits(self) -> None:
        self.native_config_path.write_text(
            'model = "native"\nunrelated_flag = false\nunrelated_count = 5000\n',
            encoding="utf-8",
        )
        self.assertEqual(self.setup().returncode, 0)
        self.assertEqual(self.run_controller("activate", key=None).returncode, 0)
        active = self.native_config_path.read_text(encoding="utf-8")
        active = active.replace("unrelated_flag = false", "unrelated_flag = 0", 1)
        active = active.replace("unrelated_count = 5000", "unrelated_count = 5000.0", 1)
        self.native_config_path.write_text(active, encoding="utf-8")

        deactivated = self.run_controller("deactivate", key=None)

        self.assertEqual(deactivated.returncode, 0, deactivated.stderr)
        restored = tomllib.loads(self.native_config_path.read_text(encoding="utf-8"))
        self.assertIs(type(restored["unrelated_flag"]), int)
        self.assertEqual(restored["unrelated_flag"], 0)
        self.assertIs(type(restored["unrelated_count"]), float)
        self.assertEqual(restored["unrelated_count"], 5000.0)

    @actions_refused_here("activate", "deactivate", "setup")
    def test_deactivate_preserves_quoted_bracket_table_after_managed_provider(self) -> None:
        self.native_config_path.write_text('model = "native"\n', encoding="utf-8")
        self.assertEqual(self.setup().returncode, 0)
        self.assertEqual(self.run_controller("activate", key=None).returncode, 0)
        self.native_config_path.write_bytes(
            self.native_config_path.read_bytes()
            + b'\n["odd]table"]\nvalue = "preserve this table"\n'
        )

        deactivated = self.run_controller("deactivate", key=None)

        self.assertEqual(deactivated.returncode, 0, deactivated.stderr)
        restored = tomllib.loads(self.native_config_path.read_text(encoding="utf-8"))
        self.assertEqual(restored["odd]table"]["value"], "preserve this table")  # type: ignore[index]

    @actions_refused_here("activate", "deactivate", "setup")
    def test_deactivate_treats_array_of_tables_as_a_provider_boundary(self) -> None:
        self.native_config_path.write_text('model = "native"\n', encoding="utf-8")
        self.assertEqual(self.setup().returncode, 0)
        self.assertEqual(self.run_controller("activate", key=None).returncode, 0)
        self.native_config_path.write_bytes(
            self.native_config_path.read_bytes()
            + b'\n[[native_entries]]\nname = "first"\n'
            + b'[[native_entries]]\nname = "second"\n'
        )

        deactivated = self.run_controller("deactivate", key=None)

        self.assertEqual(deactivated.returncode, 0, deactivated.stderr)
        restored = tomllib.loads(self.native_config_path.read_text(encoding="utf-8"))
        self.assertEqual(
            [entry["name"] for entry in restored["native_entries"]],  # type: ignore[index]
            ["first", "second"],
        )

    @actions_refused_here("activate", "deactivate", "setup")
    def test_deactivate_fails_closed_on_unparsed_table_boundary_without_mutation(self) -> None:
        self.native_config_path.write_text('model = "native"\n', encoding="utf-8")
        self.assertEqual(self.setup().returncode, 0)
        self.assertEqual(self.run_controller("activate", key=None).returncode, 0)
        self.native_config_path.write_bytes(
            self.native_config_path.read_bytes() + b'\n["odd]table"]\nvalue = "preserve"\n'
        )
        before = self.native_config_path.read_bytes()
        parse_header = CONTROLLER._header_segments

        def reject_boundary(record: object) -> tuple[str, ...] | None:
            text = getattr(record, "text", "")
            if "odd]table" in text:
                return None
            return parse_header(record)

        with mock.patch.object(CONTROLLER, "_header_segments", side_effect=reject_boundary):
            with self.assertRaises(CONTROLLER.ControllerError) as rejected:
                CONTROLLER.deactivate(codex_home=self.codex_home)

        self.assertEqual(rejected.exception.code, "config_conflict")
        self.assertEqual(self.native_config_path.read_bytes(), before)

    @actions_refused_here("activate", "deactivate", "setup")
    def test_deactivate_rejects_semantically_equivalent_inline_provider_without_mutation(self) -> None:
        self.native_config_path.write_text('model = "native"\n', encoding="utf-8")
        self.assertEqual(self.setup().returncode, 0)
        self.assertEqual(self.run_controller("activate", key=None).returncode, 0)

        active = self.native_config_path.read_text(encoding="utf-8")
        parsed = tomllib.loads(active)
        provider = parsed["model_providers"]["modelwarden"]  # type: ignore[index]
        auth = provider["auth"]  # type: ignore[index]
        prefix = active.split(CONTROLLER.BEGIN_MARKER, 1)[0]
        headers = ", ".join(
            f"{json.dumps(name)} = {json.dumps(value)}" for name, value in provider["http_headers"].items()  # type: ignore[index]
        )
        inline = (
            f'model_providers = {{ modelwarden = {{ name = {json.dumps(provider["name"])}, '
            f'base_url = {json.dumps(provider["base_url"])}, wire_api = {json.dumps(provider["wire_api"])}, '
            f'supports_websockets = {str(provider["supports_websockets"]).lower()}, '
            f'requires_openai_auth = {str(provider["requires_openai_auth"]).lower()}, '
            f"http_headers = {{ {headers} }}, "
            f'auth = {{ command = {json.dumps(auth["command"])}, args = [], '
            f'timeout_ms = {auth["timeout_ms"]}, refresh_interval_ms = {auth["refresh_interval_ms"]} }} }} }}\n'
        )
        self.native_config_path.write_text(prefix + inline, encoding="utf-8")
        before = self.native_config_path.read_bytes()

        rejected = self.run_controller("deactivate", key=None)

        self.assertNotEqual(rejected.returncode, 0)
        self.assertIn("config_conflict", rejected.stderr)
        self.assertEqual(self.native_config_path.read_bytes(), before)

    @actions_refused_here("activate", "deactivate", "setup", "status")
    def test_active_root_rejects_owned_provider_semantic_tampering(self) -> None:
        self.native_config_path.write_text('model = "native"\n', encoding="utf-8")
        self.assertEqual(self.setup().returncode, 0)
        self.assertEqual(self.run_controller("activate", key=None).returncode, 0)
        active = self.native_config_path.read_text(encoding="utf-8")
        tampered = active.replace('wire_api = "responses"', 'wire_api = "chat"', 1)
        self.native_config_path.write_text(tampered, encoding="utf-8")

        status = self.run_controller("status", key=None)
        deactivated = self.run_controller("deactivate", key=None)

        self.assertNotEqual(status.returncode, 0)
        self.assertNotEqual(deactivated.returncode, 0)
        self.assertIn("config_conflict", status.stderr)
        self.assertIn("config_conflict", deactivated.stderr)
        self.assertEqual(self.native_config_path.read_text(encoding="utf-8"), tampered)

    @actions_refused_here("activate", "deactivate", "setup", "status")
    def test_active_root_rejects_boolean_to_integer_provider_tampering(self) -> None:
        self.native_config_path.write_text('model = "native"\n', encoding="utf-8")
        self.assertEqual(self.setup().returncode, 0)
        self.assertEqual(self.run_controller("activate", key=None).returncode, 0)
        active = self.native_config_path.read_text(encoding="utf-8")
        tampered = active.replace("supports_websockets = false", "supports_websockets = 0", 1)
        self.assertNotEqual(tampered, active)
        self.native_config_path.write_text(tampered, encoding="utf-8")

        status = self.run_controller("status", key=None)
        deactivated = self.run_controller("deactivate", key=None)

        self.assertNotEqual(status.returncode, 0)
        self.assertNotEqual(deactivated.returncode, 0)
        self.assertIn("config_conflict", status.stderr)
        self.assertIn("config_conflict", deactivated.stderr)
        self.assertEqual(self.native_config_path.read_text(encoding="utf-8"), tampered)

    @actions_refused_here("activate", "deactivate", "setup", "status")
    def test_active_root_rejects_integer_to_float_provider_tampering(self) -> None:
        self.native_config_path.write_text('model = "native"\n', encoding="utf-8")
        self.assertEqual(self.setup().returncode, 0)
        self.assertEqual(self.run_controller("activate", key=None).returncode, 0)
        active = self.native_config_path.read_text(encoding="utf-8")
        tampered = active.replace("timeout_ms = 5000", "timeout_ms = 5000.0", 1)
        self.assertNotEqual(tampered, active)
        self.native_config_path.write_text(tampered, encoding="utf-8")

        status = self.run_controller("status", key=None)
        deactivated = self.run_controller("deactivate", key=None)

        self.assertNotEqual(status.returncode, 0)
        self.assertNotEqual(deactivated.returncode, 0)
        self.assertIn("config_conflict", status.stderr)
        self.assertIn("config_conflict", deactivated.stderr)
        self.assertEqual(self.native_config_path.read_text(encoding="utf-8"), tampered)

    @actions_refused_here("activate", "deactivate", "setup", "status")
    def test_active_root_rejects_boolean_model_vs_integer_activation_state(self) -> None:
        self.native_config_path.write_text('model = "native"\n', encoding="utf-8")
        self.assertEqual(self.setup().returncode, 0)
        self.assertEqual(self.run_controller("activate", key=None).returncode, 0)

        root_text = self.native_config_path.read_text(encoding="utf-8")
        self.assertIn('model = "deep"', root_text)
        tampered_root = root_text.replace('model = "deep"', "model = true", 1)
        self.native_config_path.write_text(tampered_root, encoding="utf-8")

        state_path = CONTROLLER._paths(self.codex_home).state
        state = json.loads(state_path.read_text(encoding="utf-8"))
        self.assertEqual(state["managed"]["model"], "deep")
        self.assertEqual(state["activation"]["managed"]["model"], "deep")
        state["activation"]["managed"]["model"] = 1
        state_path.write_text(json.dumps(state, indent=2) + "\n", encoding="utf-8")
        os.chmod(state_path, 0o600)

        root_before = self.native_config_path.read_bytes()
        profile_before = self.config_path.read_bytes()
        state_before = state_path.read_bytes()
        for action in ("status", "activate", "deactivate"):
            with self.subTest(action=action):
                rejected = self.run_controller(action, key=None)
                self.assertNotEqual(rejected.returncode, 0)
                self.assertIn("config_conflict", rejected.stderr)
                self.assertEqual(self.native_config_path.read_bytes(), root_before)
                self.assertEqual(self.config_path.read_bytes(), profile_before)
                self.assertEqual(state_path.read_bytes(), state_before)

    @actions_refused_here("activate", "setup", "status")
    def test_active_root_rejects_missing_key_when_activation_state_value_is_null(self) -> None:
        self.native_config_path.write_text('model = "native"\n', encoding="utf-8")
        self.assertEqual(self.setup().returncode, 0)
        self.assertEqual(self.run_controller("activate", key=None).returncode, 0)

        root_text = self.native_config_path.read_text(encoding="utf-8")
        self.assertIn('model = "deep"\n', root_text)
        tampered_root = root_text.replace('model = "deep"\n', "", 1)
        self.native_config_path.write_text(tampered_root, encoding="utf-8")

        state_path = CONTROLLER._paths(self.codex_home).state
        state = json.loads(state_path.read_text(encoding="utf-8"))
        self.assertEqual(state["managed"]["model"], "deep")
        state["activation"]["managed"]["model"] = None
        state_path.write_text(json.dumps(state, indent=2) + "\n", encoding="utf-8")
        os.chmod(state_path, 0o600)

        root_before = self.native_config_path.read_bytes()
        profile_before = self.config_path.read_bytes()
        state_before = state_path.read_bytes()
        rejected = self.run_controller("status", key=None)

        self.assertNotEqual(rejected.returncode, 0)
        self.assertIn("config_conflict", rejected.stderr)
        self.assertEqual(self.native_config_path.read_bytes(), root_before)
        self.assertEqual(self.config_path.read_bytes(), profile_before)
        self.assertEqual(state_path.read_bytes(), state_before)

    @actions_refused_here("activate", "setup", "status")
    def test_marker_like_text_in_multiline_string_and_similarly_named_provider_are_not_owned(self) -> None:
        self.native_config_path.write_text(
            'note = """\n'
            '# BEGIN MODELWARDEN CODEX PLUGIN rewritten\n'
            '[model_providers.modelwarden]\n'
            '"""\n'
            'model = "native"\n',
            encoding="utf-8",
        )
        self.assertEqual(self.setup().returncode, 0)
        self.assertEqual(self.run_controller("activate", key=None).returncode, 0)
        active = self.native_config_path.read_text(encoding="utf-8")
        active = active.replace('name = "ModelWarden"', 'name = "ModelWarden altered"', 1)
        self.native_config_path.write_text(active, encoding="utf-8")

        rejected = self.run_controller("status", key=None)

        self.assertNotEqual(rejected.returncode, 0)
        self.assertIn("config_conflict", rejected.stderr)
        self.assertIn('model_providers.modelwarden', tomllib.loads(self.native_config_path.read_text(encoding="utf-8"))["note"])

    @actions_refused_here("activate", "deactivate", "setup", "status")
    def test_client_model_and_effort_choice_is_not_a_conflict_and_deactivate_restores_native(self) -> None:
        # The Codex App's own picker writes model and effort into the root config (owner decision 2026-10-06).
        self.native_config_path.write_text('model = "native"\nmodel_reasoning_effort = "low"\n', encoding="utf-8")
        self.assertEqual(self.setup().returncode, 0)
        self.assertEqual(self.run_controller("activate", key=None).returncode, 0)
        root = self.native_config_path.read_text(encoding="utf-8")
        root = re.sub(r'(?m)^model = .*$', 'model = "general"', root, count=1)
        root = re.sub(r'(?m)^model_reasoning_effort = .*$', 'model_reasoning_effort = "high"', root, count=1)
        self.native_config_path.write_text(root, encoding="utf-8")
        status = self.run_controller("status", key=None)
        self.assertEqual(status.returncode, 0, status.stderr)
        again = self.run_controller("activate", key=None)
        self.assertEqual(again.returncode, 0, again.stderr)
        self.assertIs(json.loads(again.stdout)["already_active"], True)
        done = self.run_controller("deactivate", key=None)
        self.assertEqual(done.returncode, 0, done.stderr)
        restored = self.native_config_path.read_text(encoding="utf-8")
        self.assertIn('model = "native"', restored)
        self.assertIn('model_reasoning_effort = "low"', restored)
        self.assertNotIn("modelwarden", restored)

    @actions_refused_here("activate", "deactivate", "setup", "status")
    def test_deactivate_rejects_external_provider_or_catalog_root_edit_without_partial_restore(self) -> None:
        self.native_config_path.write_text('model = "native"\n', encoding="utf-8")
        self.assertEqual(self.setup().returncode, 0)
        self.assertEqual(self.run_controller("activate", key=None).returncode, 0)
        active_bytes = self.native_config_path.read_bytes()
        for edited in (
            re.sub(rb'(?m)^model_provider = .*$', b'model_provider = "openai"', active_bytes, count=1),
            re.sub(rb'(?m)^model_catalog_json = .*$', b'model_catalog_json = "/elsewhere.json"', active_bytes, count=1),
        ):
            with self.subTest(edited=edited[:40]):
                self.assertNotEqual(edited, active_bytes)
                self.native_config_path.write_bytes(edited)
                for action in ("status", "deactivate"):
                    failed = self.run_controller(action, key=None)
                    self.assertNotEqual(failed.returncode, 0)
                    self.assertIn("config_conflict", failed.stderr)
                self.assertEqual(self.native_config_path.read_bytes(), edited)
                self.assertTrue((self.codex_home / "modelwarden.config.toml").exists())
        self.native_config_path.write_bytes(active_bytes)

    @actions_refused_here("activate", "setup", "status")
    def test_client_choice_must_stay_a_plain_string(self) -> None:
        self.native_config_path.write_text('model = "native"\n', encoding="utf-8")
        self.assertEqual(self.setup().returncode, 0)
        self.assertEqual(self.run_controller("activate", key=None).returncode, 0)
        root = self.native_config_path.read_text(encoding="utf-8")
        for value in ('""', "true", "3"):
            with self.subTest(value=value):
                self.native_config_path.write_text(re.sub(r'(?m)^model_reasoning_effort = .*$', "model_reasoning_effort = " + value, root, count=1), encoding="utf-8")
                failed = self.run_controller("status", key=None)
                self.assertNotEqual(failed.returncode, 0)
                self.assertIn("config_conflict", failed.stderr)
        self.native_config_path.write_text(root, encoding="utf-8")

    @actions_refused_here("activate", "deactivate", "setup")
    def test_deactivate_rejects_external_native_root_mode_edit(self) -> None:
        self.native_config_path.write_text('model = "native"\n', encoding="utf-8")
        original_mode = stat.S_IMODE(self.native_config_path.stat().st_mode)
        self.assertEqual(self.setup().returncode, 0)
        self.assertEqual(self.run_controller("activate", key=None).returncode, 0)
        changed_mode = 0o600 if original_mode != 0o600 else 0o640
        os.chmod(self.native_config_path, changed_mode)

        failed = self.run_controller("deactivate", key=None)

        self.assertNotEqual(failed.returncode, 0)
        self.assertIn("config_conflict", failed.stderr)
        self.assertEqual(stat.S_IMODE(self.native_config_path.stat().st_mode), changed_mode)

    @actions_refused_here("activate", "setup")
    def test_active_setup_preserves_existing_auth_mode_without_hybrid_root_write(self) -> None:
        self.assertEqual(self.setup().returncode, 0)
        self.assertEqual(self.run_controller("activate", key=None).returncode, 0)
        profile_before = self.config_path.read_bytes()
        root_before = self.native_config_path.read_bytes()

        repeated = self.run_controller(
            "setup",
            "--model",
            "deep",
            "--effort",
            "xhigh",
            key=None,
        )

        self.assertEqual(repeated.returncode, 0, repeated.stderr)
        self.assertEqual(self.config_path.read_bytes(), profile_before)
        self.assertEqual(self.native_config_path.read_bytes(), root_before)

    @actions_refused_here("activate", "setup")
    def test_active_setup_rejects_auth_mode_change_before_profile_mutation(self) -> None:
        self.assertEqual(self.setup().returncode, 0)
        self.assertEqual(self.run_controller("activate", key=None).returncode, 0)
        profile_before = self.config_path.read_bytes()
        root_before = self.native_config_path.read_bytes()

        changed = self.run_controller(
            "setup",
            "--model",
            "deep",
            "--effort",
            "xhigh",
            "--disable-auth",
            key=None,
        )

        self.assertNotEqual(changed.returncode, 0)
        self.assertIn("config_conflict", changed.stderr)
        self.assertEqual(self.config_path.read_bytes(), profile_before)
        self.assertEqual(self.native_config_path.read_bytes(), root_before)

    @actions_refused_here("activate", "deactivate", "setup")
    def test_activate_deactivate_removes_root_when_native_root_was_absent(self) -> None:
        self.assertFalse(self.native_config_path.exists())
        self.assertEqual(self.setup().returncode, 0)
        self.assertEqual(self.run_controller("activate", key=None).returncode, 0)
        self.assertTrue(self.native_config_path.exists())
        deactivated = self.run_controller("deactivate", key=None)
        self.assertEqual(deactivated.returncode, 0, deactivated.stderr)
        self.assertFalse(self.native_config_path.exists())

    @actions_refused_here("activate", "deactivate", "setup")
    def test_deactivate_keeps_unrelated_setting_when_original_root_was_absent(self) -> None:
        self.assertFalse(self.native_config_path.exists())
        self.assertEqual(self.setup().returncode, 0)
        self.assertEqual(self.run_controller("activate", key=None).returncode, 0)
        active = self.native_config_path.read_bytes()
        provider_start = active.index(b"[model_providers.modelwarden]")
        self.native_config_path.write_bytes(
            active[:provider_start] + b'root_added_while_active = "keep"\n\n' + active[provider_start:]
        )

        deactivated = self.run_controller("deactivate", key=None)

        self.assertEqual(deactivated.returncode, 0, deactivated.stderr)
        self.assertTrue(self.native_config_path.exists())
        self.assertEqual(
            tomllib.loads(self.native_config_path.read_text(encoding="utf-8"))["root_added_while_active"],
            "keep",
        )

    @actions_refused_here("setup")
    def test_setup_accepts_file_credential_without_copying_secret(self) -> None:
        key_file = self.root / "client-api-key"
        key_file.write_text(FILE_API_KEY + "\n", encoding="utf-8")
        os.chmod(key_file, 0o600)

        result = self.run_controller(
            "setup",
            "--model",
            "deep",
            "--effort",
            "xhigh",
            "--refresh-interval-seconds",
            "300",
            key=None,
            key_file=key_file,
        )

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(FixtureHandler.requests, [("/v1/models", f"Bearer {FILE_API_KEY}")])
        state = self.state_file()
        state_data = json.loads(state.read_text(encoding="utf-8"))
        credential_path = Path(state_data["credential_path"])
        self.assertEqual(credential_path.read_text(encoding="utf-8").strip(), FILE_API_KEY)
        self.assertEqual(credential_path.stat().st_mode & 0o077, 0)
        generated = b"".join(
            path.read_bytes()
            for path in self.managed_files()
            if path != credential_path
        )
        self.assertNotIn(FILE_API_KEY.encode(), generated)
        self.assertNotIn(FILE_API_KEY, result.stdout + result.stderr)
        self.assert_restrictive_tree(self.managed_files())

    @actions_refused_here("setup")
    def test_setup_validates_before_writing_on_catalog_failure(self) -> None:
        self.write_original_config()
        original = self.config_path.read_bytes()
        FixtureHandler.status = 503

        result = self.setup()

        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.config_path.read_bytes(), original)
        self.assertEqual(
            {path.relative_to(self.codex_home) for path in self.managed_files()},
            {Path("modelwarden.config.toml"), Path("modelwarden/state.lock")},
        )
        self.assertNotIn(API_KEY, result.stdout + result.stderr)

    @actions_refused_here("setup")
    def test_setup_rejects_command_line_credentials(self) -> None:
        argv_key = "argv-credential-is-not-a-supported-input"
        result = self.run_controller(
            "setup",
            "--model",
            "deep",
            "--effort",
            "xhigh",
            "--refresh-interval-seconds",
            "300",
            "--api-key",
            argv_key,
            key=None,
        )

        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(FixtureHandler.request_count(), 0)
        self.assertEqual(self.managed_files(), [])
        self.assertIn("unrecognized arguments", result.stderr)

    @actions_refused_here("select", "setup")
    def test_select_rejects_absent_wildcard_and_unsupported_effort_without_fetching(self) -> None:
        result = self.setup()
        self.assertEqual(result.returncode, 0, result.stderr)
        original = self.config_path.read_bytes()
        FixtureHandler.reset()

        for args in (
            ("select", "--model", "missing", "--effort", "medium"),
            ("select", "--model", "*", "--effort", "medium"),
            ("select", "--model", "general", "--effort", "unsupported"),
        ):
            with self.subTest(args=args):
                rejected = self.run_controller(*args)
                self.assertNotEqual(rejected.returncode, 0)
                self.assertEqual(self.config_path.read_bytes(), original)
                self.assertEqual(FixtureHandler.request_count(), 0)
                self.assertNotIn(API_KEY, rejected.stdout + rejected.stderr)

        selected = self.run_controller("select", "--model", "general", "--effort", "medium")
        self.assertEqual(selected.returncode, 0, selected.stderr)
        config = self.read_config()
        self.assertEqual(config["model"], "general")
        self.assertEqual(config["model_reasoning_effort"], "medium")
        self.assertEqual(config["model_provider"], "modelwarden")
        self.assertEqual(FixtureHandler.request_count(), 0)

        for effort in ("xhigh", "max"):
            with self.subTest(effort=effort):
                selected_effort = self.run_controller("select", "--model", "general", "--effort", effort, key=None)
                self.assertEqual(selected_effort.returncode, 0, selected_effort.stderr)
                self.assertEqual(tomllib.loads(self.config_path.read_text(encoding="utf-8"))["model_reasoning_effort"], effort)

    @actions_refused_here("setup")
    def test_ultra_is_selectable_only_when_catalog_advertises_it(self) -> None:
        payload = catalog_payload()
        payload["models"][0]["supported_reasoning_levels"] = [
            *payload["models"][0]["supported_reasoning_levels"],
            {"effort": "ultra", "description": "Ultra orchestration metadata"},
        ]
        FixtureHandler.payload = payload
        installed = self.run_controller(
            "setup",
            "--model",
            "deep",
            "--effort",
            "ultra",
            "--refresh-interval-seconds",
            "300",
        )
        self.assertEqual(installed.returncode, 0, installed.stderr)
        self.assertEqual(self.read_config()["model_reasoning_effort"], "ultra")

        without_ultra = catalog_payload()
        with self.assertRaises(CONTROLLER.ControllerError) as absent:
            CONTROLLER._selectable(without_ultra, "deep", "ultra")
        self.assertEqual(absent.exception.code, "invalid_selection")
        with self.assertRaises(CONTROLLER.ControllerError) as arbitrary:
            CONTROLLER._selectable(without_ultra, "deep", "provider-secret-effort")
        self.assertEqual(arbitrary.exception.code, "invalid_selection")

    @actions_refused_here("activate", "deactivate", "refresh", "select", "setup")
    def test_actual_hidden_catalog_producer_setup_activation_hash_readback_and_refresh(self) -> None:
        FixtureHandler.payload = hidden_api_payload()
        expected, rendered = CONTROLLER._fetch_catalog(self.base_url, API_KEY, 2.0)
        self.assertEqual([m["slug"] for m in expected["models"]], ["deep", "general", "gpt-5.6-luna"])
        self.assertEqual([m["slug"] for m in expected["models"] if m["visibility"] == "list"], ["deep", "general"])
        cache = self.codex_home / "models_cache.json"
        cache_bytes = b'{"fetched_at":"fixture","etag":"native","client_version":"0.154.0","models":[{"slug":"native-hidden","visibility":"hide","opaque":{"keep":true}}]}\n'
        cache.write_bytes(cache_bytes)
        native_root = b'model = "native"\nmodel_provider = "openai"\n'
        self.native_config_path.write_bytes(native_root)
        installed = self.setup()
        self.assertEqual(installed.returncode, 0, installed.stderr)
        paths = CONTROLLER._paths(self.codex_home)
        state = json.loads(paths.state.read_text(encoding="utf-8"))
        self.assertEqual(paths.catalog.read_bytes(), rendered)
        self.assertEqual(state["catalog_sha256"], hashlib.sha256(rendered).hexdigest())
        loaded = CONTROLLER._load_catalog_file(paths, state)
        self.assertEqual(loaded, expected)
        hidden = CONTROLLER._selectable(loaded, "gpt-5.6-luna", "low")
        self.assertEqual(hidden, expected["models"][-1])
        self.assertIs(hidden["supported_in_api"], True)
        self.assertEqual(hidden["visibility"], "hide")
        self.assertEqual(self.native_config_path.read_bytes(), native_root)
        activated = self.run_controller("activate", key=None)
        self.assertEqual(activated.returncode, 0, activated.stderr)
        active_root = self.native_config_path.read_bytes()
        before = self.read_config()
        FixtureHandler.payload = hidden_api_payload(description_suffix=" refreshed")
        refreshed_expected, refreshed_rendered = CONTROLLER._fetch_catalog(self.base_url, API_KEY, 2.0)
        self.assertNotEqual(refreshed_rendered, rendered)
        refreshed = self.run_controller("refresh", "--force")
        self.assertEqual(refreshed.returncode, 0, refreshed.stderr)
        state = json.loads(paths.state.read_text(encoding="utf-8"))
        self.assertEqual(paths.catalog.read_bytes(), refreshed_rendered)
        self.assertEqual(state["catalog_sha256"], hashlib.sha256(refreshed_rendered).hexdigest())
        self.assertEqual(CONTROLLER._load_catalog_file(paths, state), refreshed_expected)
        self.assertEqual([m["visibility"] for m in refreshed_expected["models"]], ["list", "list", "hide"])
        self.assertEqual(CONTROLLER._selectable(refreshed_expected, "gpt-5.6-luna", "low")["description"], "Fixture hidden API alias refreshed")
        after = self.read_config()
        for key in ("model", "model_provider", "model_reasoning_effort", "model_catalog_json"):
            self.assertEqual(after[key], before[key])
        self.assertEqual((after["model"], after["model_reasoning_effort"]), ("deep", "xhigh"))
        self.assertEqual(self.native_config_path.read_bytes(), active_root)
        self.assertEqual(cache.read_bytes(), cache_bytes)
        deactivated = self.run_controller("deactivate", key=None)
        self.assertEqual(deactivated.returncode, 0, deactivated.stderr)
        self.assertEqual(self.native_config_path.read_bytes(), native_root)
        selected = self.run_controller("select", "--model", "general", "--effort", "medium", key=None)
        self.assertEqual(selected.returncode, 0, selected.stderr)
        general_activated = self.run_controller("activate", key=None)
        self.assertEqual(general_activated.returncode, 0, general_activated.stderr)
        general_before = self.read_config()
        general_root = self.native_config_path.read_bytes()
        FixtureHandler.payload = hidden_api_payload(description_suffix=" general refresh")
        general_expected, general_rendered = CONTROLLER._fetch_catalog(self.base_url, API_KEY, 2.0)
        general_refreshed = self.run_controller("refresh", "--force")
        self.assertEqual(general_refreshed.returncode, 0, general_refreshed.stderr)
        general_state = json.loads(paths.state.read_text(encoding="utf-8"))
        self.assertEqual(paths.catalog.read_bytes(), general_rendered)
        self.assertEqual(general_state["catalog_sha256"], hashlib.sha256(general_rendered).hexdigest())
        self.assertEqual(CONTROLLER._load_catalog_file(paths, general_state), general_expected)
        general_after = self.read_config()
        self.assertEqual((general_after["model"], general_after["model_reasoning_effort"]), ("general", "medium"))
        for key in ("model", "model_provider", "model_reasoning_effort", "model_catalog_json"):
            self.assertEqual(general_after[key], general_before[key])
        self.assertEqual(self.native_config_path.read_bytes(), general_root)
        self.assertEqual(cache.read_bytes(), cache_bytes)
        self.assertEqual(stat.S_IMODE(paths.catalog.stat().st_mode), 0o600)
        self.assertNotIn(API_KEY, paths.catalog.read_text(encoding="utf-8"))

    @actions_refused_here("refresh", "setup")
    def test_hidden_catalog_rejected_refresh_keeps_managed_hash_rows_and_selection(self) -> None:
        FixtureHandler.payload = hidden_api_payload()
        installed = self.setup()
        self.assertEqual(installed.returncode, 0, installed.stderr)
        paths = CONTROLLER._paths(self.codex_home)
        old_catalog = paths.catalog.read_bytes()
        old_config = self.config_path.read_bytes()
        initial_state = json.loads(paths.state.read_text(encoding="utf-8"))
        expected = CONTROLLER._load_catalog_file(paths, initial_state)
        for mutation in ("none", "api_bool_number", "order", "private", "credential"):
            payload = hidden_api_payload(description_suffix=" forbidden")
            if mutation == "none":
                payload["models"][-1]["visibility"] = "none"
            elif mutation == "api_bool_number":
                payload["models"][-1]["supported_in_api"] = 1
            elif mutation == "order":
                payload["data"].reverse()
            elif mutation == "private":
                payload["models"][-1]["slug"] = payload["data"][-1]["id"] = "_private-hidden"
            else:
                payload["models"][-1]["description"] = API_KEY
            FixtureHandler.payload = payload
            with self.subTest(mutation=mutation):
                rejected = self.run_controller("refresh", "--force")
                self.assertNotEqual(rejected.returncode, 0)
                self.assertNotIn(API_KEY, rejected.stdout + rejected.stderr)
                self.assertEqual(paths.catalog.read_bytes(), old_catalog)
                self.assertEqual(self.config_path.read_bytes(), old_config)
                state = json.loads(paths.state.read_text(encoding="utf-8"))
                self.assertEqual(state["catalog_sha256"], initial_state["catalog_sha256"])
                self.assertEqual(CONTROLLER._load_catalog_file(paths, state), expected)

    @actions_refused_here("setup")
    def test_hidden_catalog_readback_rejects_changed_visibility_under_old_hash(self) -> None:
        FixtureHandler.payload = hidden_api_payload()
        installed = self.setup()
        self.assertEqual(installed.returncode, 0, installed.stderr)
        paths = CONTROLLER._paths(self.codex_home)
        state = json.loads(paths.state.read_text(encoding="utf-8"))
        actual = CONTROLLER._load_catalog_file(paths, state)
        changed = copy.deepcopy(actual)
        changed["models"][-1]["visibility"] = "list"
        paths.catalog.write_bytes(CONTROLLER.CATALOG._render(changed))
        self.assertNotEqual(hashlib.sha256(paths.catalog.read_bytes()).hexdigest(), state["catalog_sha256"])
        with self.assertRaises(CONTROLLER.ControllerError) as rejected:
            CONTROLLER._load_catalog_file(paths, state)
        self.assertEqual(rejected.exception.code, "catalog_error")

    @actions_refused_here("refresh", "setup")
    def test_refresh_force_updates_catalog_but_never_changes_selection(self) -> None:
        result = self.setup()
        self.assertEqual(result.returncode, 0, result.stderr)
        before = self.read_config()
        catalog = self.catalog_path(before)
        old_catalog = catalog.read_bytes()
        FixtureHandler.reset()
        FixtureHandler.payload = catalog_payload(description_suffix=" refreshed")

        refreshed = self.run_controller("refresh", "--force")

        self.assertEqual(refreshed.returncode, 0, refreshed.stderr)
        self.assertEqual(FixtureHandler.request_count(), 1)
        after = self.read_config()
        self.assertEqual(after["model"], before["model"])
        self.assertEqual(after["model_provider"], before["model_provider"])
        self.assertEqual(after["model_reasoning_effort"], before["model_reasoning_effort"])
        self.assertEqual(after["model_catalog_json"], before["model_catalog_json"])
        self.assertNotEqual(catalog.read_bytes(), old_catalog)
        self.assertIn("refreshed", catalog.read_text(encoding="utf-8"))

    @actions_refused_here("setup")
    def test_concurrent_due_refreshes_coordinate_to_one_fetch_and_write(self) -> None:
        result = self.setup(interval=300)
        self.assertEqual(result.returncode, 0, result.stderr)
        state_path = self.state_file()
        state = json.loads(state_path.read_text(encoding="utf-8"))
        state["last_refresh_success_unix"] = 0
        state_path.write_text(json.dumps(state, indent=2) + "\n", encoding="utf-8")
        os.chmod(state_path, 0o600)
        FixtureHandler.reset()
        FixtureHandler.block_requests = True
        FixtureHandler.release_requests.clear()
        environment = self.controller_environment()
        command = [
            sys.executable,
            "-B",
            str(SCRIPT),
            "--codex-home",
            str(self.codex_home),
            "--base-url",
            self.base_url,
            "refresh",
        ]
        first = subprocess.Popen(
            command,
            cwd=PLUGIN_DIR,
            env=environment,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        self.assertTrue(FixtureHandler.first_request_seen.wait(timeout=3))
        second = subprocess.Popen(
            command,
            cwd=PLUGIN_DIR,
            env=environment,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        time.sleep(0.4)
        self.assertEqual(FixtureHandler.request_count(), 1)
        FixtureHandler.release_requests.set()
        first_stdout, first_stderr = first.communicate(timeout=8)
        second_stdout, second_stderr = second.communicate(timeout=8)
        self.assertEqual(first.returncode, 0, first_stderr)
        self.assertEqual(second.returncode, 0, second_stderr)
        self.assertEqual(FixtureHandler.request_count(), 1)
        self.assertNotIn(API_KEY, first_stdout + first_stderr + second_stdout + second_stderr)

    @POSIX_FLOCK
    @actions_refused_here("setup")
    def test_background_workers_share_one_worker_lock_and_due_fetch(self) -> None:
        result = self.setup(interval=300)
        self.assertEqual(result.returncode, 0, result.stderr)
        state_path = self.state_file()
        state = json.loads(state_path.read_text(encoding="utf-8"))
        state["last_refresh_success_unix"] = 0
        state_path.write_text(json.dumps(state, indent=2) + "\n", encoding="utf-8")
        os.chmod(state_path, 0o600)

        FixtureHandler.reset()
        FixtureHandler.block_requests = True
        FixtureHandler.release_requests.clear()
        module_path = PLUGIN_DIR / "scripts" / "modelwarden_codex.py"
        child_code = (
            "import importlib.util\n"
            "import sys\n"
            "import time\n"
            f"spec = importlib.util.spec_from_file_location('controller', {str(module_path)!r})\n"
            "assert spec is not None and spec.loader is not None\n"
            "module = importlib.util.module_from_spec(spec)\n"
            "sys.modules[spec.name] = module\n"
            "spec.loader.exec_module(module)\n"
            f"assert module.start_background_refresh(codex_home={str(self.codex_home)!r}) is not None\n"
            "time.sleep(2.0)\n"
        )
        environment = self.controller_environment()
        processes: list[subprocess.Popen[str]] = []
        try:
            for _ in range(2):
                processes.append(
                    subprocess.Popen(
                        [sys.executable, "-B", "-c", child_code],
                        cwd=PLUGIN_DIR,
                        env=environment,
                        stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE,
                        text=True,
                    )
                )
                if len(processes) == 1:
                    if not FixtureHandler.first_request_seen.wait(timeout=3):
                        details = []
                        for process in processes:
                            stdout, stderr = process.communicate(timeout=3)
                            details.append(
                                f"returncode={process.returncode} stdout={stdout!r} stderr={stderr!r}"
                            )
                        self.fail("background worker did not reach fake catalog: " + "; ".join(details))

            time.sleep(0.3)
            self.assertEqual(FixtureHandler.request_count(), 1)
            worker_lock_path = self.codex_home / "modelwarden" / "worker.lock"
            self.assertTrue(worker_lock_path.exists())
            with worker_lock_path.open("a+b") as worker_lock:
                try:
                    fcntl.flock(worker_lock.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError:
                    worker_lock_held = True
                else:
                    worker_lock_held = False
                    fcntl.flock(worker_lock.fileno(), fcntl.LOCK_UN)
            self.assertTrue(worker_lock_held)
            self.assertTrue(all(process.poll() is None for process in processes))
        finally:
            FixtureHandler.release_requests.set()
            for process in processes:
                try:
                    process.communicate(timeout=3)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.communicate(timeout=3)

        self.assertEqual([process.returncode for process in processes], [0, 0])
        self.assertEqual(FixtureHandler.request_count(), 1)

    @actions_refused_here("setup", "status")
    def test_status_does_not_reveal_credential(self) -> None:
        result = self.setup()
        self.assertEqual(result.returncode, 0, result.stderr)

        status = self.run_controller("status")

        self.assertEqual(status.returncode, 0, status.stderr)
        self.assertNotIn(API_KEY, status.stdout + status.stderr)
        self.assertIn("modelwarden", (status.stdout + status.stderr).lower())

    @actions_refused_here("setup", "status")
    def test_status_reports_native_quota_unavailable_without_native_evidence(self) -> None:
        installed = self.setup()
        self.assertEqual(installed.returncode, 0, installed.stderr)
        status = self.run_controller("status", key=None)
        self.assertEqual(status.returncode, 0, status.stderr)
        data = json.loads(status.stdout)
        self.assertEqual(data["native_account_quota"], "unavailable")
        self.assertFalse(data["native_root_available"])
        self.assertFalse(data["native_cache_available"])
        self.assertIn("not both available", data["native_status_note"])

    @actions_refused_here("activate", "setup", "status")
    def test_status_preserves_schema1_legacy_state_bytes_and_modes(self) -> None:
        installed = self.setup()
        self.assertEqual(installed.returncode, 0, installed.stderr)
        paths = CONTROLLER._paths(self.codex_home)
        self.assertEqual(self.run_controller("activate", key=None).returncode, 0)

        state = json.loads(paths.state.read_text(encoding="utf-8"))
        state["schema_version"] = 1
        state["config_path"] = str(paths.root_config)
        for key in (
            "layout",
            "profile_path",
            "root_config_path",
            "native_cache_path",
            "profile_sha256",
            "active_profile_sha256",
            "catalog_sha256",
        ):
            state.pop(key, None)
        paths.state.write_text(json.dumps(state, indent=2) + "\n", encoding="utf-8")
        os.chmod(paths.state, 0o640)
        paths.config.unlink()

        tracked = [
            path
            for path in (paths.state, paths.catalog, paths.root_config, paths.credential, paths.auth_helper)
            if path.exists()
        ]
        before = {
            path: (path.read_bytes(), stat.S_IMODE(path.stat().st_mode))
            for path in tracked
        }

        result = CONTROLLER.status(codex_home=self.codex_home)

        self.assertTrue(result["ok"])
        self.assertTrue(result["installed"])
        self.assertTrue(result["active"])
        for path, (content, mode) in before.items():
            self.assertEqual(path.read_bytes(), content, path)
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), mode, path)

    @actions_refused_here("setup", "uninstall")
    def test_uninstall_rejects_edited_profile_and_preserves_all_artifacts(self) -> None:
        self.write_original_config()
        result = self.setup()
        self.assertEqual(result.returncode, 0, result.stderr)
        config = self.read_config()
        catalog = self.catalog_path(config)
        state = self.state_file(
            old_values=("original-model", "original-provider", "low", "/tmp/user-owned-catalog.json")
        )
        helper = self.auth_helper({self.config_path, catalog, state})

        changed = self.config_path.read_text(encoding="utf-8")
        changed = changed.replace('model = "deep"', 'model = "later-user-model"', 1)
        changed = changed.replace('approval_policy = "on-request"', 'approval_policy = "never"', 1)
        changed = changed.replace('user_setting = "preserve-me"', 'user_setting = "later-edit"', 1)
        self.config_path.write_text(changed, encoding="utf-8")
        os.chmod(self.config_path, 0o600)

        uninstalled = self.run_controller("uninstall")

        self.assertNotEqual(uninstalled.returncode, 0)
        self.assertNotIn(API_KEY, uninstalled.stdout + uninstalled.stderr)
        self.assertIn("config_conflict", uninstalled.stderr)
        self.assertTrue(self.config_path.exists())
        self.assertTrue(catalog.exists())
        self.assertTrue(state.exists())
        self.assertTrue(helper.exists())
        self.assertIn("later-user-model", self.config_path.read_text(encoding="utf-8"))

    @actions_refused_here("select", "setup", "uninstall")
    def test_uninstall_removes_only_recorded_controller_backups(self) -> None:
        installed = self.setup()
        self.assertEqual(installed.returncode, 0, installed.stderr)
        selected = self.run_controller("select", "--model", "general", "--effort", "medium", key=None)
        self.assertEqual(selected.returncode, 0, selected.stderr)
        state_path = self.state_file()
        state = json.loads(state_path.read_text(encoding="utf-8"))
        owned = [Path(value) for value in state["owned_backups"]]
        self.assertTrue(owned)
        for path in owned:
            self.assertTrue(path.exists(), path)
        unrelated = self.config_path.with_name(f"{self.config_path.name}.bak-unrelated-evidence")
        unrelated.write_bytes(b"unrelated recovery evidence")

        removed = self.run_controller("uninstall", key=None)

        self.assertEqual(removed.returncode, 0, removed.stderr)
        self.assertFalse(self.config_path.exists())
        self.assertTrue(unrelated.exists())
        self.assertEqual(unrelated.read_bytes(), b"unrelated recovery evidence")
        for path in owned:
            self.assertFalse(path.exists(), path)

    @actions_refused_here("setup", "uninstall")
    def test_multiline_toml_content_cannot_impersonate_root_keys_or_markers(self) -> None:
        original_note = '''note = """
model = "inside-note"
# BEGIN MODELWARDEN CODEX PLUGIN (managed; use the plugin to edit)
[model_providers.modelwarden]
name = "inside-note"
# END MODELWARDEN CODEX PLUGIN
"""
"model" = """
original-model
"""
model_provider = "original-provider"
model_reasoning_effort = "low"
model_catalog_json = "/tmp/original-catalog.json"
array_value = [
  "[not-a-table]",
]

[profiles.work]
model = "profile-model"
'''
        self.config_path.write_text(original_note, encoding="utf-8")
        os.chmod(self.config_path, 0o640)

        installed = self.setup()

        self.assertEqual(installed.returncode, 0, installed.stderr)
        rendered = self.config_path.read_text(encoding="utf-8")
        self.assertIn('note = """\nmodel = "inside-note"', rendered)
        self.assertEqual(rendered.count("# BEGIN MODELWARDEN CODEX PLUGIN"), 2)
        parsed = self.read_config()
        self.assertEqual(parsed["note"].splitlines()[0], 'model = "inside-note"')
        self.assertEqual(parsed["model"], "deep")
        self.assertEqual(parsed["profiles"]["work"]["model"], "profile-model")  # type: ignore[index]
        self.assertEqual(self.config_path.stat().st_mode & 0o777, 0o640)

        removed = self.run_controller("uninstall")

        self.assertEqual(removed.returncode, 0, removed.stderr)
        self.assertFalse(self.config_path.exists())

    @actions_refused_here("setup")
    def test_setup_rolls_back_every_active_file_and_mode_after_late_failure(self) -> None:
        self.write_original_config()
        os.chmod(self.config_path, 0o640)
        original = self.config_path.read_bytes()
        paths = CONTROLLER._paths(self.codex_home)
        environment = {
            "MODELWARDEN_CLIENT_API_KEY": API_KEY,
            "MODELWARDEN_BASE_URL": self.base_url,
        }

        with mock.patch.dict(os.environ, environment, clear=False):
            with mock.patch.object(
                CONTROLLER,
                "_write_state",
                side_effect=CONTROLLER.ControllerError("filesystem_error", "injected late failure"),
            ):
                with self.assertRaises(CONTROLLER.ControllerError):
                    CONTROLLER.setup(
                        model="deep",
                        effort="xhigh",
                        base_url=self.base_url,
                        codex_home=self.codex_home,
                    )

        self.assertEqual(self.config_path.read_bytes(), original)
        self.assertEqual(self.config_path.stat().st_mode & 0o777, 0o640)
        for path in (paths.catalog, paths.auth_helper, paths.credential, paths.state):
            self.assertFalse(path.exists(), path)

    @actions_refused_here("refresh", "setup")
    def test_refresh_rolls_back_catalog_credential_and_state_after_late_failure(self) -> None:
        installed = self.setup()
        self.assertEqual(installed.returncode, 0, installed.stderr)
        paths = CONTROLLER._paths(self.codex_home)
        tracked = (paths.catalog, paths.credential, paths.state)
        before = {
            path: (path.read_bytes(), stat.S_IMODE(path.stat().st_mode))
            for path in tracked
        }
        backups_before = set(paths.catalog.parent.glob(f"{paths.catalog.name}.bak-*"))
        FixtureHandler.payload = catalog_payload(description_suffix=" transaction")

        with mock.patch.dict(os.environ, self.controller_environment(), clear=False):
            with mock.patch.object(
                CONTROLLER,
                "_write_state",
                side_effect=CONTROLLER.ControllerError("filesystem_error", "injected refresh failure"),
            ):
                with self.assertRaises(CONTROLLER.ControllerError):
                    CONTROLLER.refresh(force=True, codex_home=self.codex_home)

        for path, (content, mode) in before.items():
            self.assertEqual(path.read_bytes(), content, path)
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), mode, path)
        self.assertEqual(set(paths.catalog.parent.glob(f"{paths.catalog.name}.bak-*")), backups_before)

    @actions_refused_here("select", "setup")
    def test_select_rolls_back_config_and_state_after_late_failure(self) -> None:
        installed = self.setup()
        self.assertEqual(installed.returncode, 0, installed.stderr)
        paths = CONTROLLER._paths(self.codex_home)
        tracked = (paths.config, paths.state)
        before = {
            path: (path.read_bytes(), stat.S_IMODE(path.stat().st_mode))
            for path in tracked
        }
        backups_before = set(paths.config.parent.glob(f"{paths.config.name}.bak-*"))

        with mock.patch.dict(os.environ, self.controller_environment(), clear=False):
            with mock.patch.object(
                CONTROLLER,
                "_write_state",
                side_effect=CONTROLLER.ControllerError("filesystem_error", "injected selection failure"),
            ):
                with self.assertRaises(CONTROLLER.ControllerError):
                    CONTROLLER.select(
                        model="general",
                        effort="medium",
                        codex_home=self.codex_home,
                    )

        for path, (content, mode) in before.items():
            self.assertEqual(path.read_bytes(), content, path)
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), mode, path)
        self.assertEqual(set(paths.config.parent.glob(f"{paths.config.name}.bak-*")), backups_before)

    @actions_refused_here("select", "setup")
    def test_select_preserves_external_config_edit_detected_before_replacement(self) -> None:
        installed = self.setup()
        self.assertEqual(installed.returncode, 0, installed.stderr)
        paths = CONTROLLER._paths(self.codex_home)
        state_before = paths.state.read_bytes()
        external = paths.config.read_bytes() + b'\nexternal_edit = "preserve-me"\n'
        original_guard = CONTROLLER._require_config_unchanged

        def edit_then_check(path_set: CONTROLLER.Paths, expected: bytes) -> None:
            path_set.config.write_bytes(external)
            os.chmod(path_set.config, 0o600)
            original_guard(path_set, expected)

        with mock.patch.object(CONTROLLER, "_require_config_unchanged", side_effect=edit_then_check):
            with self.assertRaises(CONTROLLER.ControllerError) as raised:
                CONTROLLER.select(
                    model="general",
                    effort="medium",
                    codex_home=self.codex_home,
                )

        self.assertEqual(raised.exception.code, "config_conflict")
        self.assertEqual(paths.config.read_bytes(), external)
        self.assertEqual(paths.state.read_bytes(), state_before)

    @actions_refused_here("select", "setup")
    def test_select_destination_cas_rejects_edit_after_preflight_and_preserves_it(self) -> None:
        installed = self.setup()
        self.assertEqual(installed.returncode, 0, installed.stderr)
        paths = CONTROLLER._paths(self.codex_home)
        external = paths.config.read_bytes() + b'\nexternal_edit = "cas-preserve"\n'
        original_write = CONTROLLER._write_config

        def edit_then_write(
            path_set: CONTROLLER.Paths,
            rendered: bytes,
            *,
            expected: CONTROLLER.FileSnapshot | None = None,
        ) -> str:
            path_set.config.write_bytes(external)
            os.chmod(path_set.config, 0o600)
            return original_write(path_set, rendered, expected=expected)

        with mock.patch.object(CONTROLLER, "_write_config", side_effect=edit_then_write):
            with self.assertRaises(CONTROLLER.ControllerError) as raised:
                CONTROLLER.select(
                    model="general",
                    effort="medium",
                    codex_home=self.codex_home,
                )
        self.assertEqual(raised.exception.code, "config_conflict")
        self.assertEqual(paths.config.read_bytes(), external)

    @actions_refused_here("select", "setup")
    def test_rollback_preserves_external_edit_after_publication(self) -> None:
        installed = self.setup()
        self.assertEqual(installed.returncode, 0, installed.stderr)
        paths = CONTROLLER._paths(self.codex_home)
        external = paths.config.read_bytes() + b'\nexternal_edit = "rollback-preserve"\n'

        def external_write_then_fail(path_set: CONTROLLER.Paths, state: object, **_kwargs: object) -> None:
            path_set.config.write_bytes(external)
            os.chmod(path_set.config, 0o600)
            raise CONTROLLER.ControllerError("filesystem_error", "injected late failure")

        with mock.patch.dict(os.environ, self.controller_environment(), clear=False):
            with mock.patch.object(CONTROLLER, "_write_state", side_effect=external_write_then_fail):
                with self.assertRaises(CONTROLLER.ControllerError) as raised:
                    CONTROLLER.select(
                        model="general",
                        effort="medium",
                        codex_home=self.codex_home,
                    )
        self.assertEqual(raised.exception.code, "config_conflict")
        self.assertEqual(paths.config.read_bytes(), external)

    @actions_refused_here("setup")
    def test_auth_helper_rejects_non_ascii_and_whitespace_credentials(self) -> None:
        installed = self.setup()
        self.assertEqual(installed.returncode, 0, installed.stderr)
        paths = CONTROLLER._paths(self.codex_home)

        for credential in ("cl\u00e9", "two words"):
            with self.subTest(credential=credential):
                paths.credential.write_text(credential + "\n", encoding="utf-8")
                os.chmod(paths.credential, 0o600)
                result = subprocess.run(
                    [str(paths.auth_helper)],
                    text=True,
                    capture_output=True,
                    check=False,
                    timeout=2,
                )
                self.assertEqual(result.returncode, 1)
                self.assertEqual(result.stdout, "")
                self.assertIn("credential is unavailable", result.stderr)
                self.assertNotIn(credential, result.stderr)

    @actions_refused_here("setup", "uninstall")
    def test_uninstall_rolls_back_config_and_managed_files_after_write_failure(self) -> None:
        installed = self.setup()
        self.assertEqual(installed.returncode, 0, installed.stderr)
        paths = CONTROLLER._paths(self.codex_home)
        tracked = (paths.config, paths.catalog, paths.credential, paths.auth_helper, paths.state)
        before = {
            path: (path.read_bytes(), stat.S_IMODE(path.stat().st_mode))
            for path in tracked
        }
        backups_before = set(paths.config.parent.glob(f"{paths.config.name}.bak-*"))
        original_remove = CONTROLLER._remove_regular_file

        def remove_then_fail(path: Path, *, expected: CONTROLLER.FileSnapshot | None = None) -> None:
            original_remove(path, expected=expected)
            raise CONTROLLER.ControllerError("filesystem_error", "injected uninstall failure")

        with mock.patch.object(CONTROLLER, "_remove_regular_file", side_effect=remove_then_fail):
            with self.assertRaises(CONTROLLER.ControllerError):
                CONTROLLER.uninstall(codex_home=self.codex_home)

        for path, (content, mode) in before.items():
            self.assertEqual(path.read_bytes(), content, path)
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), mode, path)
        self.assertEqual(set(paths.config.parent.glob(f"{paths.config.name}.bak-*")), backups_before)

    @actions_refused_here("activate", "setup")
    def test_schema_v2_global_state_is_adopted_only_when_root_ownership_matches(self) -> None:
        installed = self.setup()
        self.assertEqual(installed.returncode, 0, installed.stderr)
        paths = CONTROLLER._paths(self.codex_home)
        activated = self.run_controller("activate", key=None)
        self.assertEqual(activated.returncode, 0, activated.stderr)
        root_before = paths.root_config.read_bytes()
        state = json.loads(paths.state.read_text(encoding="utf-8"))
        state["schema_version"] = 2
        state["config_path"] = str(paths.root_config)
        state.pop("layout", None)
        state.pop("profile_path", None)
        state.pop("root_config_path", None)
        state.pop("native_cache_path", None)
        state.pop("profile_sha256", None)
        state.pop("active_profile_sha256", None)
        paths.state.write_text(json.dumps(state, indent=2) + "\n", encoding="utf-8")
        os.chmod(paths.state, 0o600)
        paths.config.unlink()

        migrated = self.setup()

        self.assertEqual(migrated.returncode, 0, migrated.stderr)
        self.assertEqual(paths.root_config.read_bytes(), root_before)
        self.assertTrue(paths.config.exists())
        self.assertEqual(tomllib.loads(paths.config.read_text(encoding="utf-8"))["model"], "deep")
        migrated_state = json.loads(paths.state.read_text(encoding="utf-8"))
        self.assertEqual(migrated_state["schema_version"], CONTROLLER.SCHEMA_VERSION)
        self.assertTrue(migrated_state["active"])
        self.assertEqual(migrated_state["config_path"], str(paths.config))

    @actions_refused_here("activate", "setup", "status")
    def test_schema_v2_global_migration_refuses_external_root_edit_without_hybrid_profile(self) -> None:
        self.assertEqual(self.setup().returncode, 0)
        paths = CONTROLLER._paths(self.codex_home)
        self.assertEqual(self.run_controller("activate", key=None).returncode, 0)
        state = json.loads(paths.state.read_text(encoding="utf-8"))
        state["schema_version"] = 2
        state["config_path"] = str(paths.root_config)
        for key in ("layout", "profile_path", "root_config_path", "native_cache_path", "profile_sha256", "active_profile_sha256"):
            state.pop(key, None)
        paths.state.write_text(json.dumps(state, indent=2) + "\n", encoding="utf-8")
        paths.config.unlink()
        paths.root_config.write_bytes(paths.root_config.read_bytes().replace(b'model = "deep"', b'model = "external"', 1))

        rejected = self.run_controller("status", key=None)

        self.assertNotEqual(rejected.returncode, 0)
        self.assertIn("config_conflict", rejected.stderr)
        self.assertFalse(paths.config.exists())
        self.assertIn(b'model = "external"', paths.root_config.read_bytes())

    @actions_refused_here("activate", "deactivate", "setup")
    def test_schema_v2_global_migration_refuses_incomplete_restore_snapshot(self) -> None:
        self.assertEqual(self.setup().returncode, 0)
        paths = CONTROLLER._paths(self.codex_home)
        self.assertEqual(self.run_controller("activate", key=None).returncode, 0)
        state = json.loads(paths.state.read_text(encoding="utf-8"))
        state["schema_version"] = 2
        state["config_path"] = str(paths.root_config)
        for key in ("layout", "profile_path", "root_config_path", "native_cache_path", "profile_sha256", "active_profile_sha256"):
            state.pop(key, None)
        activation = state["activation"]
        activation.pop("original_root_b64", None)
        paths.state.write_text(json.dumps(state, indent=2) + "\n", encoding="utf-8")
        os.chmod(paths.state, 0o600)
        paths.config.unlink()
        root_before = paths.root_config.read_bytes()

        rejected = self.run_controller("deactivate", key=None)

        self.assertNotEqual(rejected.returncode, 0)
        self.assertIn("state_error", rejected.stderr)
        self.assertEqual(paths.root_config.read_bytes(), root_before)
        self.assertFalse(paths.config.exists())
        self.assertEqual(json.loads(paths.state.read_text(encoding="utf-8"))["schema_version"], 2)

    @actions_refused_here("setup")
    def test_non_ascii_http_bearer_is_rejected_without_reflection_or_request(self) -> None:
        result = self.setup_with_key("clé")

        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(FixtureHandler.request_count(), 0)
        self.assertIn("credential_error", result.stderr)
        self.assertNotIn("clé", result.stdout + result.stderr)

    def setup_with_key(self, key: str) -> subprocess.CompletedProcess[str]:
        return self.run_controller(
            "setup",
            "--model",
            "deep",
            "--effort",
            "xhigh",
            "--refresh-interval-seconds",
            "300",
            key=key,
        )

    def test_refresh_backoff_is_exponential_and_capped_by_interval(self) -> None:
        delays = [CONTROLLER._refresh_backoff_seconds(300, failures) for failures in range(1, 8)]

        self.assertEqual(delays[:6], [5, 10, 20, 40, 80, 160])
        self.assertEqual(delays[6], 300)
        self.assertEqual(CONTROLLER._refresh_backoff_seconds(5, 1), 5)

    @POSIX_FLOCK
    @actions_refused_here("setup", "status")
    def test_controller_deadline_covers_state_lock_wait(self) -> None:
        installed = self.setup()
        self.assertEqual(installed.returncode, 0, installed.stderr)
        paths = CONTROLLER._paths(self.codex_home)
        descriptor = os.open(paths.state_lock, os.O_RDWR | os.O_CREAT, 0o600)
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX)
            with self.assertRaises(CONTROLLER.ControllerError) as raised:
                CONTROLLER.status(
                    codex_home=self.codex_home,
                    deadline=time.monotonic() + 0.05,
                )
            self.assertEqual(raised.exception.code, "timeout")
        finally:
            fcntl.flock(descriptor, fcntl.LOCK_UN)
            os.close(descriptor)

    @actions_refused_here("setup")
    def test_disable_auth_is_explicit_and_removes_the_managed_credential(self) -> None:
        installed = self.setup()
        self.assertEqual(installed.returncode, 0, installed.stderr)
        state_path = self.state_file()
        old_state = json.loads(state_path.read_text(encoding="utf-8"))
        credential_path = Path(old_state["credential_path"])
        self.assertTrue(credential_path.exists())
        FixtureHandler.reset()

        disabled = self.run_controller(
            "setup",
            "--model",
            "deep",
            "--effort",
            "xhigh",
            "--disable-auth",
            key=None,
        )

        self.assertEqual(disabled.returncode, 0, disabled.stderr)
        self.assertEqual(FixtureHandler.requests, [("/v1/models", None)])
        self.assertFalse(credential_path.exists())
        state = json.loads(state_path.read_text(encoding="utf-8"))
        self.assertFalse(state["auth_enabled"])
        provider = self.read_config()["model_providers"]["modelwarden"]  # type: ignore[index]
        self.assertNotIn("auth", provider)

        conflicted = self.run_controller(
            "setup",
            "--model",
            "deep",
            "--effort",
            "xhigh",
            "--disable-auth",
        )
        self.assertNotEqual(conflicted.returncode, 0)
        self.assertIn("credential_error", conflicted.stderr)

    @actions_refused_here("setup")
    def test_disable_auth_is_refused_while_the_proxy_requires_a_client_key(self) -> None:
        installed = self.setup()
        self.assertEqual(installed.returncode, 0, installed.stderr)
        state_path = self.state_file()
        credential_path = Path(json.loads(state_path.read_text(encoding="utf-8"))["credential_path"])
        self.assertTrue(credential_path.exists())
        before = {path: path.read_bytes() for path in self.managed_files()}
        FixtureHandler.reset()
        FixtureHandler.client_auth = "required"

        disabled = self.run_controller(
            "setup",
            "--model",
            "deep",
            "--effort",
            "xhigh",
            "--disable-auth",
            key=None,
        )

        self.assertNotEqual(disabled.returncode, 0)
        self.assertIn("requires a client API key", disabled.stderr)
        self.assertEqual(FixtureHandler.requests, [("/v1/models", None)])
        self.assertEqual({path: path.read_bytes() for path in self.managed_files()}, before)

    @actions_refused_here("refresh", "setup")
    def test_authenticated_refresh_fails_closed_when_managed_key_is_missing(self) -> None:
        installed = self.setup()
        self.assertEqual(installed.returncode, 0, installed.stderr)
        state_path = self.state_file()
        state = json.loads(state_path.read_text(encoding="utf-8"))
        credential_path = Path(state["credential_path"])
        credential_path.unlink()
        FixtureHandler.reset()

        refreshed = self.run_controller("refresh", "--force", key=None)

        self.assertNotEqual(refreshed.returncode, 0)
        self.assertEqual(FixtureHandler.request_count(), 0)
        state_after = json.loads(state_path.read_text(encoding="utf-8"))
        self.assertTrue(state_after["auth_enabled"])
        self.assertEqual(state_after["last_refresh_error"]["code"], "credential_error")

    @actions_refused_here("select", "setup", "status")
    def test_catalog_tampering_is_rejected_before_status_or_selection(self) -> None:
        installed = self.setup()
        self.assertEqual(installed.returncode, 0, installed.stderr)
        catalog = self.catalog_path()
        catalog.write_text('{"models":[]}\n', encoding="utf-8")
        FixtureHandler.reset()

        status = self.run_controller("status", key=None)
        selected = self.run_controller(
            "select",
            "--model",
            "deep",
            "--effort",
            "xhigh",
            key=None,
        )

        self.assertNotEqual(status.returncode, 0)
        self.assertNotEqual(selected.returncode, 0)
        self.assertIn("integrity check", status.stderr)
        self.assertIn("integrity check", selected.stderr)
        self.assertEqual(FixtureHandler.request_count(), 0)

    @actions_refused_here("status")
    def test_profile_discovery_is_independent_of_routing_and_read_only(self):
        for state in ("true", "false"):
            with self.subTest(state=state):
                self.codex_home.mkdir(parents=True, exist_ok=True)
                root = self.codex_home / "config.toml"
                original = ('[plugins."modelwarden-codex@modelwarden-codex-local"]\n'
                            f'enabled = {state}\n'
                            'unrelated = "do-not-project"\n').encode()
                root.write_bytes(original)
                response = self.run_controller("status", key=None)
                self.assertEqual(response.returncode, 0, response.stderr)
                result = json.loads(response.stdout)
                self.assertFalse(result["installed"])
                self.assertEqual(result["plugin_registration"], "enabled" if state == "true" else "disabled")
                self.assertNotIn("do-not-project", response.stdout)
                self.assertEqual(root.read_bytes(), original)

    @actions_refused_here("status", "uninstall")
    def test_read_only_absent_status_and_uninstall_create_no_artifacts(self) -> None:
        status = self.run_controller("status", key=None)
        removed = self.run_controller("uninstall", key=None)

        self.assertEqual(status.returncode, 0, status.stderr)
        self.assertEqual(removed.returncode, 0, removed.stderr)
        self.assertFalse((self.codex_home / "modelwarden").exists())
        self.assertEqual(self.managed_files(), [])


if __name__ == "__main__":
    unittest.main()
