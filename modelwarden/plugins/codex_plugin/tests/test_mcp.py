#!/usr/bin/env python3
"""Disposable stdio and HTTP-fixture tests for the read-only MCP server."""

from __future__ import annotations

import json
import hashlib
import importlib.util
import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit
from unittest import mock


PLUGIN_DIR = Path(__file__).resolve().parents[1]
SERVER = PLUGIN_DIR / "scripts" / "modelwarden_mcp.py"
sys.path.insert(0, str(PLUGIN_DIR / "scripts"))
MCP_SPEC = importlib.util.spec_from_file_location("modelwarden_mcp_controller_tests", SERVER)
assert MCP_SPEC is not None and MCP_SPEC.loader is not None
MCP_MODULE = importlib.util.module_from_spec(MCP_SPEC)
sys.modules[MCP_SPEC.name] = MCP_MODULE
MCP_SPEC.loader.exec_module(MCP_MODULE)


def tools_refused_here(*names: str):
    """Codex Windows port (ADO Run 67): skip while any of these tools refuses here (the win32 allow-list, plan I0),
    keyed on the server's own check so the row runs again once its tools are enabled there; test_windows_port
    asserts that refusal natively."""
    refused = [name for name in names if MCP_MODULE._tool_refused_here(name)]
    shown = ", ".join(refused[:3]) + (f" and {len(refused) - 3} more" if len(refused) > 3 else "")
    return unittest.skipIf(bool(refused), f"{shown} refuse with unsupported_platform on native Windows (plan I0)")


class FixtureHandler(BaseHTTPRequestHandler):
    health_mode = "ok"
    provider_mode = "ok"
    requests: list[tuple[str, str | None]] = []
    management_requests: list[dict[str, object]] = []
    management_revision = "a" * 64
    management_provider_revision = "b" * 64
    health_generation = 1
    health_snapshot_calls = 0
    management_receipt: dict[str, object] | None = None
    management_mode = "ok"
    management_receipt_fault_scope: str | None = None
    management_receipt_fault: str | None = None

    def log_message(self, *_args: object) -> None:
        return

    def _send(self, status: int, value: object, content_type: str = "application/json") -> None:
        body = value if isinstance(value, bytes) else json.dumps(value).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            return

    @classmethod
    def management_snapshot(cls) -> dict[str, object]:
        health_generation = cls.health_generation
        health_entry_generation = health_generation
        if cls.management_mode == "health_snapshot_ahead" and health_generation > 0:
            health_entry_generation = health_generation - 1
        if cls.management_mode in {"health_async", "health_inline_async"} and health_generation > 1:
            cls.health_snapshot_calls += 1
            if cls.health_snapshot_calls < 2:
                health_entry_generation = health_generation - 1
        snapshot = {
            "revision": cls.management_revision,
            "entitlements": {
                "tier": "professional",
                "purchase_type": "subscription",
                "active_features": ["provider_routing", "advanced_dashboard", "approval_flow"],
                "licensed_features": ["provider_routing", "advanced_dashboard", "approval_flow"],
                "grace_state": "active",
                "time_guard_state": "valid",
                "enforcement_reason": None,
            },
            "provider_refs": [] if cls.management_mode == "empty_inventory" else ["fixture", "fixture-fallback", "fixture-unassigned"],
            "routes": [] if cls.management_mode == "empty_inventory" else [
                {
                    "name": "general",
                    "bindings": [{"provider_ref": "fixture", "priority": 0, "status": "configured", "auth_status": "server_managed"}],
                },
                {
                    "name": "fallback",
                    "bindings": [{"provider_ref": "fixture-fallback", "priority": 0, "status": "configured", "auth_status": "server_managed"}],
                },
            ],
            "aliases": {"default": "general"},
            "policy": {
                "heuristics": {"unjudged_flag_action": "ask", "pattern_tiers": {"shell": "judge"}},
                "judge": {
                    "on_error": "allow",
                    "timeout_ms": 1000,
                    "max_retries": 2,
                    "retry_on_rate_limit": True,
                    "review_policy": "flagged_only",
                    "smart_mode": False,
                    "context_messages": 4,
                    "context_token_budget": 1000,
                    "script_inspection_lines": 20,
                    "include_tool_args": True,
                    "tool_part_truncation": 512,
                    "self_consistency": False,
                    "self_consistency_retries": 0,
                    "confidence_rethreshold": 0.5,
                    "max_tokens": 256,
                    "log_prompts": False,
                    "managed": None,
                    "provider_chain": [{"index": 0, "kind": "provider_ref", "provider_ref": "fixture"}],
                },
            },
            "credentials": {
                "revision": cls.management_revision,
                "provider_revision": cls.management_provider_revision,
                "accounts": [{"account_id": "acct-fixture", "mode": "referenced", "can_reload": True, "key_slots": 1}],
            },
            "health": {"generation": health_generation, "entries": [] if cls.management_mode == "empty_inventory" else [
                {"identity": {"kind": "catalog", "provider_ref": "fixture"}, "status": "healthy", "latency_ms": 4, "stale": False, "generation": health_entry_generation},
                {"identity": {"kind": "catalog", "provider_ref": "fixture-fallback"}, "status": "healthy", "latency_ms": 5, "stale": False, "generation": health_entry_generation},
                {"identity": {"kind": "catalog", "provider_ref": "fixture-unassigned"}, "status": "healthy", "latency_ms": 6, "stale": False, "generation": health_entry_generation},
            ]},
        }
        if cls.management_mode in {"inline", "health_inline_async", "health_inline_missing"}:
            snapshot["routes"][0]["bindings"][0]["provider_ref"] = None
            if cls.management_mode == "inline":
                snapshot["health"]["entries"][0] = {"identity": {"kind": "inline", "route_name": "general", "index": 0}, "status": "healthy", "latency_ms": 4, "stale": False, "generation": health_entry_generation}
            elif cls.management_mode == "health_inline_async" and health_generation > 1:
                snapshot["health"]["entries"].append({"identity": {"kind": "inline", "route_name": "general", "index": 0}, "status": "healthy", "latency_ms": 4, "stale": False, "generation": health_entry_generation})
        return snapshot

    @classmethod
    def management_receipt_with_fault(cls, receipt: dict[str, object]) -> dict[str, object]:
        result = dict(receipt)
        actor = receipt.get("actor")
        if isinstance(actor, dict):
            result["actor"] = dict(actor)
        if cls.management_receipt_fault == "extra_receipt_field":
            result["unexpected"] = "fixture"
        elif cls.management_receipt_fault == "missing_receipt_field":
            result.pop("timestamp", None)
        elif cls.management_receipt_fault == "extra_actor_field":
            result["actor"]["unexpected"] = "fixture"
        elif cls.management_receipt_fault == "missing_actor_field":
            result["actor"].pop("kind", None)
        else:
            raise AssertionError(f"unknown receipt fault: {cls.management_receipt_fault}")
        return result

    @classmethod
    def preview_changes(cls, operation: str, payload: dict[str, object]) -> list[dict[str, object]]:
        snapshot = cls.management_snapshot()
        if operation in {"route_bindings", "route_order"}:
            route = payload["route"]
            route_state = next(item for item in snapshot["routes"] if item["name"] == route)
            before = route_state["bindings"]
            after = before
            if operation == "route_bindings":
                after = [{"provider_ref": item["provider_ref"], "priority": item["priority"], "status": "configured", "auth_status": "server_managed"} for item in payload["bindings"]]
            return [{"path": f"routes.{route}", "before": before, "after": after}]
        if operation in {"alias_set", "alias_delete"}:
            alias = payload["alias"]
            before = snapshot["aliases"].get(alias)
            after = payload.get("target") if operation == "alias_set" else None
            return [{"path": f"aliases.{alias}", "before": before, "after": after}]
        if operation == "heuristics_tuning":
            before = snapshot["policy"]["heuristics"]
            after = dict(before)
            after.update(payload)
            return [{"path": "policy.heuristics", "before": before, "after": after}]
        if operation == "judge_settings":
            before = snapshot["policy"]["judge"]
            after = dict(before)
            after.update(payload)
            # As the server's no_limit_at_or_below_zero: 0 or below is stored as 0.
            for key in ("context_messages", "script_inspection_lines", "tool_part_truncation"):
                if isinstance(after.get(key), int) and after[key] < 0:
                    after[key] = 0
            return [{"path": "policy.judge", "before": before, "after": after}]
        if operation == "judge_chain":
            chain = snapshot["policy"]["judge"]["provider_chain"]
            return [{"path": "policy.judge.provider_chain", "before": chain, "after": chain}]
        if operation == "approval_decide":
            token_hash = hashlib.sha256(payload["token"].encode("utf-8")).hexdigest()[:12]
            return [{"path": f"approvals.{token_hash}", "before": {"state": "pending"}, "after": {"decision": payload["decision"]}}]
        if operation == "credentials_reload":
            account_id = payload["account_id"]
            return [{"path": f"credentials.accounts.{account_id}", "before": {"state": "references_loaded"}, "after": {"state": "reference_reload_requested"}}]
        if operation == "provider_health_refresh":
            return [{"path": "health.generation", "before": cls.health_generation, "after": cls.health_generation + 1}]
        raise AssertionError(operation)

    def do_GET(self) -> None:  # noqa: N802 - stdlib handler protocol
        parsed = urlsplit(self.path)
        auth = self.headers.get("Authorization")
        type(self).requests.append((parsed.path, auth))
        if parsed.path == "/admin/api/v1/management/snapshot":
            if auth != "Bearer ADMIN":
                self._send(401, {"error": {"code": "auth_required"}})
                return
            self._send(200, type(self).management_snapshot())
            return
        if parsed.path.startswith("/admin/api/v1/management/actions/"):
            if auth != "Bearer ADMIN":
                self._send(401, {"error": {"code": "auth_required"}})
                return
            if type(self).management_receipt is None:
                self._send(404, {"error": {"code": "not_found"}})
            else:
                receipt = dict(type(self).management_receipt)
                if type(self).management_receipt_fault_scope == "action_status":
                    receipt = type(self).management_receipt_with_fault(receipt)
                if type(self).management_mode == "status_mismatch":
                    receipt["action_id"] = "different-status-action"
                self._send(200, {"ok": True, "receipt": receipt})
            return
        if parsed.path == "/admin/api/v1/credentials":
            if auth != "Bearer ADMIN":
                self._send(401, {"error": {"code": "auth_required"}})
                return
            self._send(200, {
                "revision": type(self).management_revision,
                "mode": "protected",
                "legacy_admin_bearer": False,
                "proxy_key_in_config": False,
                "proxy_key_mode": "referenced",
                "proxy_key_source": "environment",
                "provider_accounts": [{"account_id": "acct-fixture", "display_name": "Fixture", "mode": "referenced", "key_slots": 1, "has_primary": True, "can_reload": True}],
                "inline_providers": [],
                "provider_revision": type(self).management_provider_revision,
                "wrapper_revision": "wrapper-revision",
                "wrapper": {"enabled": False},
                "drain_revision": "drain-revision",
                "log_drains": [],
                "mcp_servers": [],
                "notification_revision": "notification-revision",
                "notification_channels": [],
                "migration_supported": True,
                "persistence_available": True,
                "credential_source": "environment",
                "backup_inventory": {"available": False, "matching_files": 0, "truncated": False},
            })
            return
        if parsed.path == "/admin/api/v1/approvals/pending":
            if auth != "Bearer ADMIN":
                self._send(401, {"error": {"code": "auth_required"}})
                return
            args_redacted = {"command": "safe"}
            reasoning = "redacted"
            if type(self).management_mode == "pending_nested_token":
                args_redacted["nested"] = {"raw": "RAW-APPROVAL-TOKEN"}
                reasoning = "raw RAW-APPROVAL-TOKEN"
            self._send(200, {"pending": [{"token": "RAW-APPROVAL-TOKEN", "state": "pending", "tool_name": "fixture_tool", "call_id": "call-1", "session_id": "session-1", "args_redacted": args_redacted, "judge_reasoning": reasoning, "created_at": "2026-09-27T00:00:00Z", "expires_in_secs": 60}]})
            return
        if parsed.path == "/health":
            if type(self).health_mode == "header_drip":
                # Each byte arrives within the socket timeout, but the whole
                # header must still obey the tool's total deadline.
                wire = b'HTTP/1.1 200 OK\r\nContent-Length: 15\r\nConnection: close\r\n\r\n{"status":"ok"}'
                for byte in wire:
                    try:
                        self.wfile.write(bytes([byte]))
                        self.wfile.flush()
                    except (BrokenPipeError, ConnectionResetError):
                        return
                    time.sleep(0.02)
                return
            if type(self).health_mode == "late_body_stall":
                self.send_response(200)
                self.send_header("Content-Length", "15")
                self.send_header("Connection", "close")
                self.end_headers()
                try:
                    self.wfile.write(b'{')
                    self.wfile.flush()
                    time.sleep(0.27)
                    self.wfile.write(b'"')
                    self.wfile.flush()
                    time.sleep(0.5)
                except (BrokenPipeError, ConnectionResetError):
                    return
                return
            if type(self).health_mode == "timeout":
                time.sleep(0.25)
                return
            if type(self).health_mode == "http_error":
                self._send(503, {"secret": "fixture-http-body-must-not-leak"})
                return
            if type(self).health_mode == "malformed":
                self._send(200, b"not-json")
                return
            if type(self).health_mode == "redirect":
                self.send_response(302)
                self.send_header("Location", "https://untrusted.example/health")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            if type(self).health_mode == "oversize":
                self._send(200, b"x" * (256 * 1024 + 1))
                return
            if type(self).health_mode == "drip":
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Connection", "close")
                self.end_headers()
                for chunk in (b'{"status":"', b"o", b"k", b'"}'):
                    try:
                        self.wfile.write(chunk)
                        self.wfile.flush()
                    except (BrokenPipeError, ConnectionResetError):
                        return
                    time.sleep(0.06)
                return
            self._send(200, {"status": "ok"})
            return
        if parsed.path == "/v1/models":
            self._send(
                200,
                {
                    "object": "list",
                    "data": [{
                        "id": "general",
                        "object": "model",
                        "created": 0,
                        "owned_by": "modelwarden",
                        "name": "general",
                        "reasoning": True,
                        "upstream_unknown": "RAW-MODEL-CONTEXT",
                    }],
                    "models": [{
                        "slug": "general",
                        "display_name": "General",
                        "default_reasoning_level": "medium",
                        "supported_reasoning_levels": [{"effort": "medium", "description": "balanced"}],
                        "supports_reasoning_summaries": True,
                        "supports_reasoning_summary_parameter": True,
                        "context_window": None,
                        "max_context_window": None,
                        "multi_agent_version": "v2",
                        "unknown_catalog_field": "RAW-CATALOG-CONTEXT",
                    }],
                },
            )
            return
        if parsed.path == "/admin/api/v1/providers":
            if auth != "Bearer ADMIN":
                self._send(401, {"error": "wrong-authority"})
                return
            if type(self).provider_mode == "slow":
                time.sleep(0.11)
            self._send(
                200,
                {
                    "routes": [
                        {
                            "model": "general",
                            "providers": [
                                {
                                    "name": "fixture",
                                    "endpoint": "https://upstream.example/v1?api_key=QUERYSECRET",
                                    "format": "openai_responses",
                                    "priority": 0,
                                    "status": "configured INFERENCE",
                                    "chatgpt_subscription_mode": False,
                                    "auth": {
                                        "type": "api_key",
                                        "credential_ref": "CREDENTIALSECRET",
                                        "status": "configured",
                                        "account_email": "ACCOUNTSECRET",
                                    },
                                    "upstream_unknown": "RAW-UPSTREAM-CONFIG",
                                }
                            ],
                        }
                    ],
                    "unassigned": [],
                    "cache": {"provider_ttl_sec": 30, "route_ttl_sec": 30},
                    "message": "authorization: Bearer BODYSECRET",
                },
            )
            return
        if parsed.path == "/admin/api/v1/providers/health":
            if auth != "Bearer ADMIN":
                self._send(401, {"error": "wrong-authority"})
                return
            if type(self).provider_mode == "slow":
                time.sleep(0.11)
            if type(self).provider_mode == "mixed_variants":
                self._send(200, [
                    {
                        "identity": {
                            "kind": "catalog",
                            "provider_ref": "fixture",
                            "route_name": "RAW-INLINE-FIELD",
                            "index": 91,
                        },
                        "provider_revision": "rev-catalog",
                        "name": "catalog-fixture",
                        "model": "general",
                        "status": "healthy",
                        "latency_ms": 12,
                        "stale": False,
                        "generation": 1,
                    },
                    {
                        "identity": {
                            "kind": "inline",
                            "route_name": "inline-fixture",
                            "index": 2,
                            "provider_ref": "RAW-CATALOG-FIELD",
                        },
                        "provider_revision": "rev-inline",
                        "name": "inline-fixture",
                        "model": "general",
                        "status": "healthy",
                        "latency_ms": 13,
                        "stale": False,
                        "generation": 2,
                    },
                ])
                return
            self._send(200, [{
                "identity": {"kind": "catalog", "provider_ref": "fixture"},
                "provider_revision": "rev-1",
                "name": "fixture",
                "endpoint": "https://upstream.example/v1?token=ENDPOINTSECRET",
                "format": "openai_responses",
                "auth_style": "bearer",
                "account_ref": "ACCOUNTSECRET",
                "transport_ref": "TRANSPORTSECRET",
                "model": "general",
                "status": "healthy",
                "latency_ms": 12,
                "checked_at": 123,
                "stale": False,
                "detail": "raw provider detail SECRETDETAIL",
                "auth_status": "configured",
                "generation": 1,
                "token": "HEALTHSECRET",
            }])
            return
        if parsed.path == "/admin/api/v1/entitlements":
            if auth != "Bearer ADMIN":
                self._send(401, {"error": "wrong-authority"})
                return
            self._send(200, {
                "tier": "free",
                "purchase_type": "private",
                "enforcement_reason": None,
                "token_generation": 7,
                "input_tokens": 11,
                "api_key": "ENTITLEMENTSECRET",
                "active_features": ["provider_routing"],
                "licensed_features": ["provider_routing"],
                "provider_count": 1,
                "provider_secret_context": "RAW-ENTITLEMENT-CONTEXT",
            })
            return
        if parsed.path == "/admin/api/v1/audit":
            if auth != "Bearer ADMIN":
                self._send(401, {"error": "wrong-authority"})
                return
            limit = parse_qs(parsed.query).get("limit", [""])[0]
            self._send(200, {"events": [{
                "allocation_id": "allocation-1",
                "timestamp": "2026-09-14T12:00:00Z",
                "event_id": "event-1",
                "session_id": "session-1",
                "trace_id": "trace-1",
                "call_id": "call_C1_mcp_audit_identity",
                "provider": "fixture",
                "model": "general",
                "tool_name": "shell",
                "tool_args_redacted": {"prompt": "RAW-AUDIT-ARGUMENT"},
                "args_hash": 12,
                "heuristic_result": "allow",
                "judge_result": "allow",
                "final_action": "allow",
                "risk_level": "low",
                "latency_ms": 4,
                "wire_format": "openai",
                "upstream_provider_name": "fixture",
                "upstream_model": "general",
                "judge_reasoning": "RAW-JUDGE-PROMPT",
                "judge_attempt_count": 1,
                "cache_creation_input_tokens": 3,
                "cache_read_input_tokens": 5,
                "dlp_verdict": "none",
                "dlp_categories": [],
                "approval_state": "approved",
                "approval_token": "AUDITSECRET",
                "customer_context": "RAW-AUDIT-CONTEXT",
            }], "count": 1, "limit": int(limit)})
            return
        if parsed.path == "/admin/api/v1/errors":
            if auth != "Bearer ADMIN":
                self._send(401, {"error": "wrong-authority"})
                return
            self._send(200, {"groups": [{
                "id": "error-1",
                "category": "upstream",
                "severity": "error",
                "message": "token=ERRORSECRET raw context must not escape",
                "count": 2,
                "first_seen_ms": 10,
                "last_seen_ms": 20,
                "timestamp_ms": 20,
                "fingerprint": "fingerprint-1",
                "sample_stack": "RAW-STACK",
                "metadata": {"prompt": "RAW-ERROR-CONTEXT"},
            }], "total": 1, "limit": 20})
            return
        self._send(404, {"error": "fixture-not-found"})

    def do_POST(self) -> None:  # noqa: N802 - stdlib handler protocol
        parsed = urlsplit(self.path)
        auth = self.headers.get("Authorization")
        length = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(length) or b"{}")
        type(self).management_requests.append({"method": "POST", "path": parsed.path, "headers": dict(self.headers), "body": body})
        if auth != "Bearer ADMIN":
            self._send(401, {"error": {"code": "auth_required"}})
            return
        if parsed.path == "/admin/api/v1/management/preview":
            if type(self).management_mode == "license":
                self._send(402, {"error": {"code": "license_required", "entitlement": {"feature": "provider_routing", "state": "revoked"}}})
                return
            if type(self).management_mode == "stale":
                self._send(409, {"error": {"code": "stale_revision", "current_revision": "d" * 64}})
                return
            if set(body) != {"operation", "payload", "expected_revision"}:
                self._send(400, {"error": {"code": "invalid_request"}})
                return
            operation = body["operation"]
            payload = body["payload"]
            expected_payload_keys = {
                "route_bindings": {"route", "bindings"},
                "route_order": {"route", "binding_indices"},
                "alias_set": {"alias", "target"},
                "alias_delete": {"alias"},
                "heuristics_tuning": set(payload),
                "judge_settings": set(payload),
                "judge_chain": set(payload),
                "approval_decide": {"token", "decision"},
                "credentials_reload": {"account_id", "provider_revision"},
                "provider_health_refresh": set(),
            }.get(operation)
            if expected_payload_keys is not None and operation not in {"heuristics_tuning", "judge_settings", "judge_chain"} and set(payload) != expected_payload_keys:
                self._send(400, {"error": {"code": "invalid_payload"}})
                return
            if operation == "heuristics_tuning" and (not set(payload) or set(payload) - {"unjudged_flag_action", "pattern_tiers"}):
                self._send(400, {"error": {"code": "invalid_payload"}})
                return
            if operation == "judge_settings" and (not set(payload) or set(payload) - {"on_error", "timeout_ms", "max_retries", "retry_on_rate_limit", "review_policy", "smart_mode", "context_messages", "context_token_budget", "script_inspection_lines", "include_tool_args", "tool_part_truncation", "self_consistency", "self_consistency_retries", "confidence_rethreshold", "max_tokens", "log_prompts", "managed"}):
                self._send(400, {"error": {"code": "invalid_payload"}})
                return
            if operation == "judge_chain":
                chain_shapes = {
                    "move": {"operation", "from_index", "to_index"},
                    "delete": {"operation", "index"},
                    "replace_provider_ref": {"operation", "index", "provider_ref"},
                    "append_provider_ref": {"operation", "provider_ref"},
                }
                if payload.get("operation") not in chain_shapes or set(payload) != chain_shapes[payload["operation"]]:
                    self._send(400, {"error": {"code": "invalid_payload"}})
                    return
            digest = hashlib.sha256(json.dumps(payload, ensure_ascii=True, separators=(",", ":")).encode("utf-8")).hexdigest()
            preview = {"ok": True, "operation": operation, "action_id": "action-fixture-1", "requires_confirmation": True, "confirmation_id": "confirm-fixture-123456", "payload_digest": digest, "revision": type(self).management_revision, "expires_at": int(time.time()) + 60, "changes": type(self).preview_changes(operation, payload), "warnings": [], "entitlement": {"feature": "provider_routing", "state": "enabled"}}
            if type(self).management_mode == "preview_operation":
                preview["operation"] = "wrong_operation"
            elif type(self).management_mode == "preview_confirmation":
                preview["requires_confirmation"] = False
            elif type(self).management_mode == "preview_revision":
                preview["revision"] = "d" * 64
            self._send(200, preview)
            return
        if parsed.path == "/admin/api/v1/management/apply":
            if set(body) != {"operation", "payload", "confirmation_id", "payload_digest", "expected_revision", "confirmation"}:
                self._send(400, {"error": {"code": "invalid_request"}})
                return
            if type(self).management_mode == "unknown":
                self._send(500, {"error": {"code": "server_failed", "detail": "raw secret must not escape"}})
                return
            if type(self).management_mode == "operator_session_status":
                # The shape of handlers/approvals.rs and session_stops.rs.
                self._send(403, {"status": "operator_session_required", "error": "A Claude Code call is approved or denied only from a signed-in dashboard session with password protection; an API token cannot decide it."})
                return
            if type(self).management_mode == "operator_session_code":
                # The shape of credentials_api.rs rejection().
                self._send(403, {"code": "operator_session_required", "error": "Changing the dashboard password or protection needs a signed-in dashboard session. An API token cannot do it."})
                return
            if type(self).management_mode == "bad_receipt":
                self._send(200, {"ok": True, "receipt": {"action_id": "action-fixture-1", "operation": body.get("operation"), "result": "applied"}})
                return
            if type(self).management_mode == "mismatch":
                receipt = {"action_id": "different-action", "operation": body["operation"], "result": "applied", "actor": {"kind": "admin_bearer"}, "before_revision": body["expected_revision"], "after_revision": "c" * 64, "audit_event_id": "audit-fixture-1", "persistence": "committed", "runtime": "applied", "restart_required": False, "timestamp": int(time.time())}
                operation_result = {"health_generation": type(self).health_generation} if body.get("operation") == "provider_health_refresh" else None
                self._send(200, {"ok": True, "action_id": "different-action", "operation_result": operation_result, "snapshot": type(self).management_snapshot(), "receipt": receipt})
                return
            if type(self).management_mode == "rejected":
                receipt = {"action_id": "action-fixture-1", "operation": body["operation"], "result": "rejected", "actor": {"kind": "admin_bearer"}, "before_revision": None, "after_revision": None, "audit_event_id": "audit-fixture-rejected", "persistence": "not_committed", "runtime": "not_applied", "restart_required": False, "timestamp": int(time.time())}
                type(self).management_receipt = receipt
                operation_result = {"health_generation": type(self).health_generation} if body.get("operation") == "provider_health_refresh" else None
                self._send(200, {"ok": True, "action_id": "action-fixture-1", "operation_result": operation_result, "snapshot": type(self).management_snapshot(), "receipt": receipt})
                return
            if type(self).management_mode == "malformed_apply":
                self._send(200, b"not-json")
                return
            if type(self).management_mode == "oversize_apply":
                self._send(200, b"x" * (128 * 1024 + 1))
                return
            if type(self).management_mode == "redirect_apply":
                self.send_response(302)
                self.send_header("Location", "https://untrusted.example/apply")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            if body.get("confirmation") != "user_confirmed":
                self._send(400, {"error": {"code": "stale_confirmation"}})
                return
            operation = body["operation"]
            after_revision = "c" * 64
            before_revision = body["expected_revision"] if operation not in {"approval_decide", "provider_health_refresh"} else None
            if type(self).management_mode == "bad_revision":
                before_revision = None
            if operation not in {"approval_decide", "provider_health_refresh"}:
                type(self).management_revision = after_revision
            dispatch_generation = None
            if operation == "provider_health_refresh" and type(self).management_mode not in {"health_no_advance"}:
                type(self).health_generation += 1
                dispatch_generation = type(self).health_generation
                type(self).health_snapshot_calls = 0
                if type(self).management_mode == "health_snapshot_ahead":
                    type(self).health_generation += 1
            elif operation == "provider_health_refresh":
                dispatch_generation = type(self).health_generation
            persistence = "not_committed" if operation in {"approval_decide", "provider_health_refresh"} else "committed"
            after = None if operation in {"approval_decide", "provider_health_refresh"} else after_revision
            receipt = {"action_id": "action-fixture-1", "operation": operation, "result": "applied", "actor": {"kind": "admin_bearer"}, "before_revision": before_revision, "after_revision": after, "audit_event_id": "audit-fixture-1", "persistence": persistence, "runtime": "applied", "restart_required": False, "timestamp": int(time.time())}
            type(self).management_receipt = receipt
            response_receipt = receipt
            if type(self).management_receipt_fault_scope == "apply":
                response_receipt = type(self).management_receipt_with_fault(receipt)
            operation_result = {"health_generation": dispatch_generation} if operation == "provider_health_refresh" else None
            self._send(200, {"ok": True, "action_id": "action-fixture-1", "operation_result": operation_result, "snapshot": type(self).management_snapshot(), "receipt": response_receipt})
            return
        self._send(404, {"error": {"code": "not_found"}})


class McpServerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        FixtureHandler.health_mode = "ok"
        FixtureHandler.provider_mode = "ok"
        FixtureHandler.requests = []
        cls.httpd = ThreadingHTTPServer(("127.0.0.1", 0), FixtureHandler)
        cls.thread = threading.Thread(target=cls.httpd.serve_forever, daemon=True)
        cls.thread.start()
        cls.base_url = f"http://127.0.0.1:{cls.httpd.server_port}"
        cls.codex_home_fixture = tempfile.TemporaryDirectory()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.httpd.shutdown()
        cls.httpd.server_close()
        cls.thread.join(timeout=2)
        cls.codex_home_fixture.cleanup()

    def setUp(self) -> None:
        FixtureHandler.health_mode = "ok"
        FixtureHandler.provider_mode = "ok"
        FixtureHandler.requests.clear()
        FixtureHandler.management_requests.clear()
        FixtureHandler.management_revision = "a" * 64
        FixtureHandler.management_provider_revision = "b" * 64
        FixtureHandler.health_generation = 1
        FixtureHandler.health_snapshot_calls = 0
        FixtureHandler.management_receipt = None
        FixtureHandler.management_mode = "ok"
        FixtureHandler.management_receipt_fault_scope = None
        FixtureHandler.management_receipt_fault = None
        with MCP_MODULE._APPROVAL_REFS_LOCK:
            MCP_MODULE._APPROVAL_REFS.clear()
        with MCP_MODULE._PREVIEW_BINDINGS_LOCK:
            MCP_MODULE._PREVIEW_BINDINGS.clear()

    def env(self, **values: str) -> dict[str, str]:
        result = os.environ.copy()
        for key in (
            "MODELWARDEN_BASE_URL",
            "MODELWARDEN_CLIENT_API_KEY",
            "MODELWARDEN_CLIENT_API_KEY_FILE",
            "MODELWARDEN_ADMIN_BEARER",
            "MODELWARDEN_ADMIN_BEARER_FILE",
            "MODELWARDEN_MCP_CONNECT_TIMEOUT_SECONDS",
            "MODELWARDEN_MCP_REQUEST_TIMEOUT_SECONDS",
            "MODELWARDEN_MCP_TOOL_DEADLINE_SECONDS",
            "MODELWARDEN_CODEX_HOME",
            "CODEX_HOME",
        ):
            result.pop(key, None)
        result.update(
            {
                "MODELWARDEN_BASE_URL": self.base_url,
                "MODELWARDEN_CODEX_HOME": self.codex_home_fixture.name,
                # Stale-trust B0: the server's hook watch reads the home the hook reads
                # (CODEX_HOME, else HOME/.codex). A scratch home for both, so no session
                # here can read a real ~/.codex or reach the proxy it names.
                "CODEX_HOME": self.codex_home_fixture.name,
                "HOME": self.codex_home_fixture.name,
                **values,
            }
        )
        return result

    def assert_scratch_home(self, env: dict[str, str]) -> None:
        # Stale-trust B0: the server's hook watch reads CODEX_HOME, else HOME/.codex; a session here
        # must never see a real home (it could name a live proxy).
        scratch = os.path.realpath(tempfile.gettempdir())
        for name in ("CODEX_HOME", "HOME"):
            self.assertTrue(os.path.realpath(env[name]).startswith(scratch + os.sep), f"{name} is not a scratch folder")

    def session(self, messages: list[object], env: dict[str, str] | None = None) -> list[dict[str, object]]:
        self.assert_scratch_home(env or self.env())
        process = subprocess.Popen(
            [sys.executable, str(SERVER)],
            cwd=PLUGIN_DIR,
            env=env or self.env(),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        wire = "\n".join(message if isinstance(message, str) else json.dumps(message) for message in messages) + "\n"
        stdout, stderr = process.communicate(wire, timeout=5)
        self.assertEqual(process.returncode, 0, stderr)
        self.assertEqual(stderr, "")
        return [json.loads(line) for line in stdout.splitlines() if line.strip()]

    def initialize(self, *extra: object, env: dict[str, str] | None = None) -> list[dict[str, object]]:
        messages: list[object] = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05"}},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            *extra,
            {"jsonrpc": "2.0", "id": 99, "method": "shutdown"},
        ]
        return self.session(messages, env)

    def test_free_management_entitlements_have_no_purchase_type(self) -> None:
        # The proxy reports Free (no license) with an empty purchase type; the
        # management snapshot must stay usable, and other fields stay strict.
        free = {
            "tier": "free",
            "purchase_type": "",
            "active_features": [],
            "licensed_features": [],
            "grace_state": "active",
            "time_guard_state": "valid",
            "enforcement_reason": None,
        }
        projected = MCP_MODULE._project_management_entitlements(free)
        self.assertEqual(projected["tier"], "free")
        self.assertIsNone(projected["purchase_type"])
        for key in ("tier", "grace_state", "time_guard_state"):
            with self.subTest(empty=key), self.assertRaises(MCP_MODULE.McpFailure):
                MCP_MODULE._project_management_entitlements({**free, key: ""})
        with self.assertRaises(MCP_MODULE.McpFailure):
            MCP_MODULE._project_management_entitlements({**free, "purchase_type": "x" * 10_000})

    @tools_refused_here(
        "modelwarden_admin_action_status",
        "modelwarden_admin_alias_apply",
        "modelwarden_admin_approval_decide",
        "modelwarden_admin_approval_pending",
        "modelwarden_admin_credentials_reload",
        "modelwarden_admin_credentials_status",
        "modelwarden_admin_heuristics_apply",
        "modelwarden_admin_judge_chain_apply",
        "modelwarden_admin_judge_settings_apply",
        "modelwarden_admin_provider_health_refresh",
        "modelwarden_admin_route_bindings_apply",
        "modelwarden_admin_route_order_apply",
        "modelwarden_admin_snapshot",
        "modelwarden_audit_recent",
        "modelwarden_codex_activate",
        "modelwarden_codex_deactivate",
        "modelwarden_codex_hooks_mode",
        "modelwarden_codex_refresh",
        "modelwarden_codex_select",
        "modelwarden_codex_setup",
        "modelwarden_codex_status",
        "modelwarden_codex_uninstall",
        "modelwarden_entitlements",
        "modelwarden_errors_recent",
        "modelwarden_health",
        "modelwarden_models",
        "modelwarden_provider_status",
    )
    def test_initialize_lists_bounded_diagnostics_and_codex_controls(self) -> None:
        responses = self.initialize({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        self.assertEqual(responses[0]["result"]["serverInfo"], {"name": "modelwarden-codex", "version": "0.4.25"})
        tools = responses[1]["result"]["tools"]
        names = {entry["name"] for entry in tools}
        self.assertEqual(
            names,
            {
                "modelwarden_health",
                "modelwarden_models",
                "modelwarden_provider_status",
                "modelwarden_entitlements",
                "modelwarden_audit_recent",
                "modelwarden_errors_recent",
                "modelwarden_admin_snapshot",
                "modelwarden_admin_action_status",
                "modelwarden_admin_provider_health_refresh",
                "modelwarden_admin_route_bindings_apply",
                "modelwarden_admin_route_order_apply",
                "modelwarden_admin_alias_apply",
                "modelwarden_admin_heuristics_apply",
                "modelwarden_admin_judge_settings_apply",
                "modelwarden_admin_judge_chain_apply",
                "modelwarden_admin_approval_pending",
                "modelwarden_admin_approval_decide",
                "modelwarden_admin_credentials_status",
                "modelwarden_admin_credentials_reload",
                "modelwarden_codex_status",
                "modelwarden_codex_setup",
                "modelwarden_codex_select",
                "modelwarden_codex_refresh",
                "modelwarden_codex_activate",
                "modelwarden_codex_deactivate",
                "modelwarden_codex_uninstall",
                "modelwarden_codex_hooks_mode",
            },
        )
        self.assertNotIn("mcpServers", json.dumps(tools))
        by_name = {entry["name"]: entry for entry in tools}
        for name in {
            "modelwarden_health",
            "modelwarden_models",
            "modelwarden_provider_status",
            "modelwarden_entitlements",
            "modelwarden_audit_recent",
            "modelwarden_errors_recent",
            "modelwarden_codex_status",
        }:
            self.assertTrue(by_name[name]["annotations"]["readOnlyHint"])
            self.assertFalse(by_name[name]["annotations"]["destructiveHint"])
        for name in {
            "modelwarden_codex_setup",
            "modelwarden_codex_select",
            "modelwarden_codex_refresh",
            "modelwarden_codex_activate",
            "modelwarden_codex_deactivate",
            "modelwarden_codex_uninstall",
            "modelwarden_codex_hooks_mode",
        }:
            self.assertFalse(by_name[name]["annotations"]["readOnlyHint"])
        self.assertTrue(by_name["modelwarden_codex_uninstall"]["annotations"]["destructiveHint"])
        for name in {
            "modelwarden_admin_snapshot",
            "modelwarden_admin_action_status",
            "modelwarden_admin_approval_pending",
            "modelwarden_admin_credentials_status",
        }:
            self.assertTrue(by_name[name]["annotations"]["readOnlyHint"])
            self.assertFalse(by_name[name]["annotations"]["destructiveHint"])
        for name in {
            "modelwarden_admin_provider_health_refresh",
            "modelwarden_admin_route_bindings_apply",
            "modelwarden_admin_route_order_apply",
            "modelwarden_admin_heuristics_apply",
            "modelwarden_admin_judge_settings_apply",
            "modelwarden_admin_credentials_reload",
        }:
            self.assertFalse(by_name[name]["annotations"]["readOnlyHint"])
            self.assertFalse(by_name[name]["annotations"]["destructiveHint"])
        for name in {"modelwarden_admin_alias_apply", "modelwarden_admin_judge_chain_apply", "modelwarden_admin_approval_decide"}:
            self.assertFalse(by_name[name]["annotations"]["readOnlyHint"])
            self.assertTrue(by_name[name]["annotations"]["destructiveHint"])
        setup_schema = by_name["modelwarden_codex_setup"]["inputSchema"]
        self.assertEqual(setup_schema["properties"]["disable_auth"]["type"], "boolean")
        self.assertFalse(by_name["modelwarden_admin_route_bindings_apply"]["inputSchema"]["additionalProperties"])
        self.assertEqual(by_name["modelwarden_admin_alias_apply"]["inputSchema"]["properties"]["operation"]["enum"], ["set", "delete"])

    @tools_refused_here("modelwarden_codex_status", "modelwarden_health")
    def test_package_identity_and_manifest_launch_keep_codex_controls_available(self) -> None:
        plugin = json.loads((PLUGIN_DIR / ".codex-plugin" / "plugin.json").read_text(encoding="utf-8"))
        self.assertEqual(plugin["name"], "modelwarden-codex")
        self.assertEqual(plugin["version"], "0.4.25")
        self.assertEqual(plugin["interface"]["displayName"], "ModelWarden for Codex")
        # Hooks are found at the conventional hooks/hooks.json (no manifest field) and stay
        # inert until hooks mode is enabled (Codex ignores untrusted hooks).
        self.assertNotIn("hooks", plugin)
        self.assertEqual(
            sorted(
                entry.name
                for entry in (PLUGIN_DIR / "hooks").iterdir()
                if entry.name != "__pycache__"
            ),
            ["hooks.json", "modelwarden_hook.py", "run-hook.sh"],
        )
        self.assertFalse((PLUGIN_DIR / ".claude-plugin").exists())
        manifest = json.loads((PLUGIN_DIR / plugin["mcpServers"]).read_text(encoding="utf-8"))
        self.assertEqual(set(manifest["mcpServers"]), {"modelwarden-codex"})
        server = manifest["mcpServers"]["modelwarden-codex"]

        messages = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05"}},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "modelwarden_health", "arguments": {}}},
            {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "modelwarden_codex_status", "arguments": {}}},
            {"jsonrpc": "2.0", "id": 99, "method": "shutdown"},
        ]
        with tempfile.TemporaryDirectory(prefix="mw-codex-identity-") as codex_home:
            environment = self.env(MODELWARDEN_CODEX_HOME=codex_home, HOME=codex_home)
            self.assert_scratch_home(environment)
            process = subprocess.run(
                [server["command"], *server["args"]],
                cwd=PLUGIN_DIR / server["cwd"],
                env=environment,
                input="\n".join(json.dumps(message) for message in messages) + "\n",
                capture_output=True,
                text=True,
                timeout=5,
            )
            self.assertEqual(process.returncode, 0, process.stderr)
            self.assertEqual(process.stderr, "")
            responses = [json.loads(line) for line in process.stdout.splitlines() if line.strip()]
            self.assertEqual(responses[0]["result"]["serverInfo"], {"name": plugin["name"], "version": plugin["version"]})
            advertised_tools = {tool["name"] for tool in responses[1]["result"]["tools"]}
            self.assertEqual(advertised_tools, set(server["enabled_tools"]))
            self.assertTrue(responses[2]["result"]["structuredContent"]["ok"])
            self.assertEqual(responses[3]["result"]["structuredContent"], {"ok": True, "action": "status", "installed": False})
            self.assertEqual(list(Path(codex_home).iterdir()), [])
        self.assertEqual(FixtureHandler.requests, [("/health", None)])

    def test_empty_resource_discovery_is_supported_for_stock_hosts(self) -> None:
        responses = self.initialize(
            {"jsonrpc": "2.0", "id": 2, "method": "resources/list", "params": {}},
            {"jsonrpc": "2.0", "id": 3, "method": "resources/templates/list", "params": {}},
        )

        capabilities = responses[0]["result"]["capabilities"]
        self.assertEqual(capabilities["resources"], {"subscribe": False, "listChanged": False})
        self.assertEqual(responses[1]["result"], {"resources": []})
        self.assertEqual(responses[2]["result"], {"resourceTemplates": []})

    def test_manifest_enables_exact_management_tools_and_host_prompts_writes(self) -> None:
        manifest = json.loads((PLUGIN_DIR / ".mcp.json").read_text(encoding="utf-8"))
        server = manifest["mcpServers"]["modelwarden-codex"]
        enabled = set(server["enabled_tools"])
        management = {
            "modelwarden_admin_snapshot",
            "modelwarden_admin_action_status",
            "modelwarden_admin_provider_health_refresh",
            "modelwarden_admin_route_bindings_apply",
            "modelwarden_admin_route_order_apply",
            "modelwarden_admin_alias_apply",
            "modelwarden_admin_heuristics_apply",
            "modelwarden_admin_judge_settings_apply",
            "modelwarden_admin_judge_chain_apply",
            "modelwarden_admin_approval_pending",
            "modelwarden_admin_approval_decide",
            "modelwarden_admin_credentials_status",
            "modelwarden_admin_credentials_reload",
        }
        self.assertTrue(management.issubset(enabled))
        for name in {
            "modelwarden_admin_provider_health_refresh",
            "modelwarden_admin_route_bindings_apply",
            "modelwarden_admin_route_order_apply",
            "modelwarden_admin_alias_apply",
            "modelwarden_admin_heuristics_apply",
            "modelwarden_admin_judge_settings_apply",
            "modelwarden_admin_judge_chain_apply",
            "modelwarden_admin_approval_decide",
            "modelwarden_admin_credentials_reload",
        }:
            self.assertEqual(server["tools"][name]["approval_mode"], "prompt")
        for name in {"modelwarden_admin_snapshot", "modelwarden_admin_action_status", "modelwarden_admin_approval_pending", "modelwarden_admin_credentials_status"}:
            self.assertNotIn(name, server["tools"])

    @tools_refused_here("modelwarden_codex_status")
    def test_codex_status_is_safe_before_setup(self) -> None:
        responses = self.initialize(
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "modelwarden_codex_status", "arguments": {}},
            }
        )
        result = responses[1]["result"]["structuredContent"]
        self.assertEqual(result, {"ok": True, "action": "status", "installed": False})

    @tools_refused_here("modelwarden_health", "modelwarden_models")
    def test_public_tools_use_only_client_credential(self) -> None:
        responses = self.initialize(
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "modelwarden_health", "arguments": {}}},
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "modelwarden_models", "arguments": {}}},
            env=self.env(MODELWARDEN_CLIENT_API_KEY="INFERENCE"),
        )
        self.assertTrue(responses[1]["result"]["structuredContent"]["ok"])
        self.assertTrue(responses[2]["result"]["structuredContent"]["ok"])
        self.assertIn(("/v1/models", "Bearer INFERENCE"), FixtureHandler.requests)
        self.assertNotIn(("/health", "Bearer INFERENCE"), FixtureHandler.requests)

    @tools_refused_here("modelwarden_entitlements", "modelwarden_health")
    def test_stock_codex_tool_metadata_is_accepted_without_becoming_authority(self) -> None:
        metadata = {
            "callId": "fixture-call", "itemId": "fixture-item",
            "plugin_id": "modelwarden-codex@personal", "progressToken": 1,
            "threadId": "fixture-thread", "x-codex-turn-metadata": {"turn_id": "fixture-turn"},
            "MODELWARDEN_BASE_URL": "http://127.0.0.1:1/metadata-must-not-route",
            "authorization": "UNTRUSTED-METADATA-SECRET",
        }
        responses = self.initialize(
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {
                "name": "modelwarden_health", "arguments": {}, "_meta": metadata,
            }},
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {
                "name": "modelwarden_entitlements", "arguments": {}, "_meta": metadata,
            }},
            {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {
                "name": "modelwarden_health", "arguments": {}, "_meta": [],
            }},
            env=self.env(),
        )
        self.assertTrue(responses[1]["result"]["structuredContent"]["ok"])
        self.assertEqual(responses[2]["result"]["structuredContent"]["error"]["code"], "auth_required")
        self.assertEqual(responses[3]["error"]["data"]["code"], "invalid_tool_metadata")
        self.assertEqual(FixtureHandler.requests, [("/health", None)])
        self.assertNotIn("UNTRUSTED-METADATA-SECRET", json.dumps(responses))
        self.assertNotIn("fixture-thread", json.dumps(responses))

    @tools_refused_here("modelwarden_entitlements")
    def test_admin_authority_is_required_and_not_inferred(self) -> None:
        responses = self.initialize(
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "modelwarden_entitlements", "arguments": {}}},
            env=self.env(MODELWARDEN_CLIENT_API_KEY="INFERENCE"),
        )
        result = responses[1]["result"]
        self.assertTrue(result["isError"])
        self.assertEqual(result["structuredContent"]["error"]["code"], "auth_required")
        self.assertNotIn("INFERENCE", json.dumps(result))
        self.assertEqual(FixtureHandler.requests, [])

    @tools_refused_here("modelwarden_provider_status")
    def test_admin_file_ref_and_recursive_redaction(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            credential_file = Path(directory) / "admin-bearer"
            credential_file.write_text("ADMIN\n", encoding="utf-8")
            responses = self.initialize(
                {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "modelwarden_provider_status", "arguments": {}}},
                env=self.env(
                    MODELWARDEN_CLIENT_API_KEY="INFERENCE",
                    MODELWARDEN_ADMIN_BEARER_FILE=str(credential_file),
                ),
            )
        result = responses[1]["result"]
        self.assertFalse(result["isError"])
        rendered = json.dumps(result)
        for secret in (
            "INFERENCE", "CREDENTIALSECRET", "QUERYSECRET", "BODYSECRET", "HEALTHSECRET",
            "ACCOUNTSECRET", "TRANSPORTSECRET", "ENDPOINTSECRET", "SECRETDETAIL",
        ):
            self.assertNotIn(secret, rendered)
        self.assertIn("[REDACTED]", rendered)
        self.assertIn(("/admin/api/v1/providers", "Bearer ADMIN"), FixtureHandler.requests)

    @tools_refused_here(
        "modelwarden_audit_recent",
        "modelwarden_entitlements",
        "modelwarden_errors_recent",
        "modelwarden_models",
    )
    def test_endpoint_projections_omit_raw_context_and_keep_safe_metrics(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            credential_file = Path(directory) / "admin-bearer"
            credential_file.write_text("ADMIN\n", encoding="utf-8")
            responses = self.initialize(
                {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "modelwarden_models", "arguments": {}}},
                {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "modelwarden_entitlements", "arguments": {}}},
                {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "modelwarden_audit_recent", "arguments": {"limit": 5}}},
                {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "modelwarden_errors_recent", "arguments": {"limit": 5}}},
                env=self.env(
                    MODELWARDEN_CLIENT_API_KEY="INFERENCE",
                    MODELWARDEN_ADMIN_BEARER_FILE=str(credential_file),
                ),
            )
        models = responses[1]["result"]["structuredContent"]["data"]
        self.assertEqual(models["models"][0]["slug"], "general")
        self.assertIsNone(models["models"][0]["context_window"])
        self.assertIsNone(models["models"][0]["max_context_window"])
        self.assertNotIn("RAW-MODEL-CONTEXT", json.dumps(models))
        self.assertNotIn("RAW-CATALOG-CONTEXT", json.dumps(models))

        entitlements = responses[2]["result"]["structuredContent"]["data"]
        self.assertEqual(entitlements["token_generation"], 7)
        self.assertNotIn("input_tokens", entitlements)
        self.assertNotIn("RAW-ENTITLEMENT-CONTEXT", json.dumps(entitlements))

        audit = responses[3]["result"]["structuredContent"]["data"]
        event = audit["events"][0]
        self.assertEqual(event["event_id"], "event-1")
        self.assertEqual(event["call_id"], "call_C1_mcp_audit_identity")
        self.assertEqual(event["cache_creation_input_tokens"], 3)
        self.assertNotIn("RAW-AUDIT-ARGUMENT", json.dumps(audit))
        self.assertNotIn("RAW-AUDIT-CONTEXT", json.dumps(audit))
        self.assertNotIn("RAW-JUDGE-PROMPT", json.dumps(audit))
        self.assertNotIn("AUDITSECRET", json.dumps(audit))

        errors = responses[4]["result"]["structuredContent"]["data"]
        self.assertEqual(errors["groups"][0]["id"], "error-1")
        self.assertEqual(errors["groups"][0]["count"], 2)
        self.assertNotIn("RAW-ERROR-CONTEXT", json.dumps(errors))
        self.assertNotIn("RAW-STACK", json.dumps(errors))
        self.assertNotIn("ERRORSECRET", json.dumps(errors))

    def test_audit_page_discloses_a_partial_answer(self) -> None:
        """Sieve #9303 / Coordinator #9387: completeness reaches the agent."""
        partial = MCP_MODULE._project_audit({
            "events": [{"tool_name": "shell"}],
            "count": 1,
            "limit": 1,
            "complete": False,
            "incomplete_reason": "history_window_truncated",
        })
        self.assertIs(partial["complete"], False)
        self.assertEqual(partial["incomplete_reason"], "history_window_truncated")
        text = MCP_MODULE._text({"ok": True, "data": partial})
        self.assertIn("partial page", text)
        self.assertIn("history_window_truncated", text)

        whole = MCP_MODULE._project_audit({
            "events": [{"tool_name": "shell"}],
            "count": 1,
            "limit": 1,
            "complete": True,
        })
        self.assertIs(whole["complete"], True)
        self.assertNotIn("incomplete_reason", whole)
        self.assertNotIn("partial page", MCP_MODULE._text({"ok": True, "data": whole}))

        # An older proxy omits both keys, and they stay absent.
        legacy = MCP_MODULE._project_audit({"events": [], "count": 0, "limit": 10})
        self.assertNotIn("complete", legacy)
        self.assertNotIn("incomplete_reason", legacy)

        with self.assertRaises(MCP_MODULE.McpFailure):
            MCP_MODULE._project_audit({
                "events": [], "count": 0, "limit": 10, "complete": "false",
            })
        with self.assertRaises(MCP_MODULE.McpFailure):
            MCP_MODULE._project_audit({
                "events": [], "count": 0, "limit": 10,
                "complete": False, "incomplete_reason": "some_new_reason",
            })

    def test_audit_call_id_requires_string(self) -> None:
        legacy = MCP_MODULE._project_audit({
            "events": [{"tool_name": "shell"}],
            "count": 1,
            "limit": 1,
        })
        self.assertNotIn("call_id", legacy["events"][0])

        with self.assertRaises(MCP_MODULE.McpFailure):
            MCP_MODULE._project_audit({
                "events": [{"call_id": 123}],
                "count": 1,
                "limit": 1,
            })

    @tools_refused_here("modelwarden_provider_status")
    def test_provider_status_uses_one_total_deadline_for_both_gets(self) -> None:
        FixtureHandler.provider_mode = "slow"
        with tempfile.TemporaryDirectory() as directory:
            credential_file = Path(directory) / "admin-bearer"
            credential_file.write_text("ADMIN\n", encoding="utf-8")
            started = time.monotonic()
            responses = self.initialize(
                {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "modelwarden_provider_status", "arguments": {}}},
                env=self.env(
                    MODELWARDEN_ADMIN_BEARER_FILE=str(credential_file),
                    MODELWARDEN_MCP_CONNECT_TIMEOUT_SECONDS="0.20",
                    MODELWARDEN_MCP_REQUEST_TIMEOUT_SECONDS="0.20",
                    MODELWARDEN_MCP_TOOL_DEADLINE_SECONDS="0.15",
                ),
            )
        self.assertLess(time.monotonic() - started, 1.0)
        self.assertEqual(responses[1]["result"]["structuredContent"]["error"]["code"], "timeout")

    @tools_refused_here("modelwarden_provider_status")
    def test_provider_health_identity_projection_keeps_selected_variant_fields(self) -> None:
        FixtureHandler.provider_mode = "mixed_variants"
        with tempfile.TemporaryDirectory() as directory:
            credential_file = Path(directory) / "admin-bearer"
            credential_file.write_text("ADMIN\n", encoding="utf-8")
            responses = self.initialize(
                {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "modelwarden_provider_status", "arguments": {}}},
                env=self.env(MODELWARDEN_ADMIN_BEARER_FILE=str(credential_file)),
            )
        result = responses[1]["result"]
        self.assertFalse(result["isError"])
        health = result["structuredContent"]["data"]["provider_health"]
        self.assertEqual(health[0]["identity"], {"kind": "catalog", "provider_ref": "fixture"})
        self.assertEqual(
            health[1]["identity"],
            {"kind": "inline", "route_name": "inline-fixture", "index": 2},
        )

    @tools_refused_here("modelwarden_health")
    def test_total_deadline_limits_header_and_body_drips(self) -> None:
        for mode in ("header_drip", "late_body_stall"):
            with self.subTest(mode=mode):
                FixtureHandler.health_mode = mode
                started = time.monotonic()
                responses = self.initialize(
                    {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "modelwarden_health", "arguments": {}}},
                    env=self.env(
                        MODELWARDEN_MCP_CONNECT_TIMEOUT_SECONDS="1",
                        MODELWARDEN_MCP_REQUEST_TIMEOUT_SECONDS="1",
                        MODELWARDEN_MCP_TOOL_DEADLINE_SECONDS="0.30",
                    ),
                )
                elapsed = time.monotonic() - started
                self.assertEqual(responses[1]["result"]["structuredContent"]["error"]["code"], "timeout")
                # Includes fresh Python process startup; the broken behavior
                # takes >0.57 s for body and >1 s for headers.
                self.assertLess(elapsed, 0.50, f"{mode} escaped the total deadline")

    @tools_refused_here("modelwarden_health")
    def test_http_error_timeout_and_malformed_json_are_truthful(self) -> None:
        FixtureHandler.health_mode = "http_error"
        responses = self.initialize(
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "modelwarden_health", "arguments": {}}}
        )
        error = responses[1]["result"]["structuredContent"]["error"]
        self.assertEqual(error["code"], "http_error")
        self.assertEqual(error["status"], 503)
        self.assertNotIn("fixture-http-body-must-not-leak", json.dumps(responses[1]))

        FixtureHandler.health_mode = "timeout"
        timeout_env = self.env(
            MODELWARDEN_MCP_CONNECT_TIMEOUT_SECONDS="0.05",
            MODELWARDEN_MCP_REQUEST_TIMEOUT_SECONDS="0.05",
        )
        responses = self.initialize(
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "modelwarden_health", "arguments": {}}},
            env=timeout_env,
        )
        self.assertEqual(responses[1]["result"]["structuredContent"]["error"]["code"], "timeout")

        FixtureHandler.health_mode = "malformed"
        responses = self.initialize(
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "modelwarden_health", "arguments": {}}}
        )
        self.assertEqual(responses[1]["result"]["structuredContent"]["error"]["code"], "schema_error")

        FixtureHandler.health_mode = "redirect"
        responses = self.initialize(
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "modelwarden_health", "arguments": {}}},
            env=self.env(MODELWARDEN_CLIENT_API_KEY="INFERENCE"),
        )
        self.assertEqual(responses[1]["result"]["structuredContent"]["error"]["code"], "redirect_rejected")
        self.assertNotIn("untrusted.example", json.dumps(responses[1]))
        self.assertNotIn(("/health", "Bearer INFERENCE"), FixtureHandler.requests)

        FixtureHandler.health_mode = "oversize"
        responses = self.initialize(
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "modelwarden_health", "arguments": {}}}
        )
        self.assertEqual(responses[1]["result"]["structuredContent"]["error"]["code"], "response_too_large")

        FixtureHandler.health_mode = "drip"
        responses = self.initialize(
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "modelwarden_health", "arguments": {}}},
            env=self.env(
                MODELWARDEN_MCP_CONNECT_TIMEOUT_SECONDS="0.10",
                MODELWARDEN_MCP_REQUEST_TIMEOUT_SECONDS="0.10",
                MODELWARDEN_MCP_TOOL_DEADLINE_SECONDS="0.15",
            ),
        )
        self.assertEqual(responses[1]["result"]["structuredContent"]["error"]["code"], "timeout")

    def test_malformed_json_and_unknown_tool_never_print_diagnostics(self) -> None:
        deep = "{" + '"a":{' * 40 + '"x":1' + "}" * 40 + "}"
        oversized = "{" + '"x":"' + ("x" * (128 * 1024)) + '"}'
        responses = self.session(
            [
                "{not-json",
                deep,
                oversized,
                {"jsonrpc": "2.0", "id": {"not": "scalar"}, "method": "ping"},
                {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "modelwarden_health", "arguments": {}, "path": "/arbitrary"}},
                {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "../arbitrary", "arguments": {}}},
                {"jsonrpc": "2.0", "id": 99, "method": "shutdown"},
            ],
            self.env(),
        )
        self.assertEqual(responses[0]["error"]["code"], -32700)
        self.assertEqual(responses[1]["error"]["code"], -32600)
        self.assertEqual(responses[2]["error"]["code"], -32600)
        self.assertEqual(responses[3]["error"]["code"], -32600)
        self.assertEqual(responses[4]["error"]["code"], -32602)
        self.assertEqual(responses[5]["error"]["code"], -32602)
        self.assertNotIn("arbitrary", json.dumps(responses[5]))

    @tools_refused_here("modelwarden_health")
    def test_bad_credential_role_configuration_is_rejected(self) -> None:
        responses = self.initialize(
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "modelwarden_health", "arguments": {}}},
            env=self.env(MODELWARDEN_CLIENT_API_KEY="SAME", MODELWARDEN_ADMIN_BEARER="SAME"),
        )
        self.assertEqual(responses[1]["result"]["structuredContent"]["error"]["code"], "configuration_error")

        oversized = "C" * (16 * 1024 + 1)
        responses = self.initialize(
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "modelwarden_health", "arguments": {}}},
            env=self.env(MODELWARDEN_CLIENT_API_KEY=oversized),
        )
        self.assertEqual(responses[1]["result"]["structuredContent"]["error"]["code"], "configuration_error")
        self.assertNotIn(oversized, json.dumps(responses[1]))

        responses = self.initialize(
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "modelwarden_health", "arguments": {}}},
            env=self.env(MODELWARDEN_CLIENT_API_KEY="clé"),
        )
        self.assertEqual(responses[1]["result"]["structuredContent"]["error"]["code"], "configuration_error")
        self.assertNotIn("clé", json.dumps(responses[1]))

    @tools_refused_here("modelwarden_admin_snapshot")
    def test_admin_snapshot_is_redacted_and_requires_distinct_admin_authority(self) -> None:
        responses = self.initialize(
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "modelwarden_admin_snapshot", "arguments": {}}},
            env=self.env(MODELWARDEN_ADMIN_BEARER="ADMIN", MODELWARDEN_CLIENT_API_KEY="INFERENCE"),
        )
        result = responses[1]["result"]["structuredContent"]
        self.assertTrue(result["ok"])
        self.assertEqual(result["source"], {"authority": "administrator", "revision": "a" * 64})
        rendered = json.dumps(result)
        for secret in ("SNAPSHOT-SECRET-MUST-NOT-ESCAPE", "https://secret.example", "RAW-JUDGE-PROMPT", "/secret", "SECRET"):
            self.assertNotIn(secret, rendered)
        self.assertEqual(FixtureHandler.requests, [("/admin/api/v1/management/snapshot", "Bearer ADMIN")])

        FixtureHandler.requests.clear()
        responses = self.initialize(
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "modelwarden_admin_snapshot", "arguments": {}}},
            env=self.env(MODELWARDEN_CLIENT_API_KEY="INFERENCE"),
        )
        error = responses[1]["result"]["structuredContent"]["error"]
        self.assertEqual(error["code"], "auth_required")
        self.assertEqual(FixtureHandler.requests, [])

    @tools_refused_here("modelwarden_admin_route_bindings_apply")
    def test_management_preview_defaults_to_read_only_and_uses_fixed_facade_shape(self) -> None:
        responses = self.initialize(
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "modelwarden_admin_route_bindings_apply", "arguments": {
                "route": "general", "bindings": [{"provider_ref": "fixture", "priority": 1}], "expected_revision": "a" * 64,
            }}},
            env=self.env(MODELWARDEN_ADMIN_BEARER="ADMIN"),
        )
        result = responses[1]["result"]["structuredContent"]
        self.assertTrue(result["ok"])
        self.assertEqual(result["mode"], "preview")
        self.assertEqual(result["data"]["action_id"], "action-fixture-1")
        self.assertFalse(any(item["path"] == "/admin/api/v1/management/apply" for item in FixtureHandler.management_requests))
        self.assertEqual(len(FixtureHandler.management_requests), 1)
        request = FixtureHandler.management_requests[0]
        self.assertEqual(request["path"], "/admin/api/v1/management/preview")
        self.assertEqual(request["body"], {"operation": "route_bindings", "payload": {"route": "general", "bindings": [{"provider_ref": "fixture", "priority": 1}]}, "expected_revision": "a" * 64})
        self.assertEqual(request["headers"]["Authorization"], "Bearer ADMIN")
        self.assertNotIn("DROP", json.dumps(result))
        self.assertNotIn("SECRET", json.dumps(result))
        with mock.patch.dict(os.environ, self.env(MODELWARDEN_ADMIN_BEARER="ADMIN"), clear=True):
            caller_action = MCP_MODULE._tool_result("modelwarden_admin_route_bindings_apply", {
                "route": "general", "bindings": [{"provider_ref": "fixture", "priority": 1}], "expected_revision": "a" * 64,
                "action_id": "caller-chosen-action",
            })
        self.assertTrue(caller_action["isError"])
        self.assertEqual(caller_action["structuredContent"]["error"]["code"], "invalid_arguments")

    def test_management_apply_sends_cas_headers_and_requires_receipt_plus_post_snapshot(self) -> None:
        env = self.env(MODELWARDEN_ADMIN_BEARER="ADMIN")
        with mock.patch.dict(os.environ, env, clear=True):
            settings = MCP_MODULE.load_settings()
            preview = MCP_MODULE._management_tool("route_order", {"route": "general", "binding_indices": [0], "expected_revision": "a" * 64}, settings=settings, deadline=time.monotonic() + 5)["data"]
        FixtureHandler.management_requests.clear()
        FixtureHandler.requests.clear()
        with mock.patch.dict(os.environ, env, clear=True):
            result = MCP_MODULE._management_tool("route_order", {"route": "general", "binding_indices": [0], "expected_revision": "a" * 64, "confirm": True, "confirmation_id": preview["confirmation_id"], "payload_digest": preview["payload_digest"]}, settings=MCP_MODULE.load_settings(), deadline=time.monotonic() + 5)
        self.assertTrue(result["ok"])
        self.assertEqual(result["mode"], "applied")
        self.assertEqual(result["receipt"]["action_id"], "action-fixture-1")
        self.assertEqual(result["source"]["revision"], "c" * 64)
        post = next(item for item in FixtureHandler.management_requests if item["path"] == "/admin/api/v1/management/apply")
        self.assertEqual(post["body"]["confirmation"], "user_confirmed")
        self.assertNotIn("action_id", post["body"])
        self.assertEqual(post["body"]["expected_revision"], "a" * 64)
        self.assertEqual(post["headers"]["If-Match"], '"' + "a" * 64 + '"')
        self.assertNotIn("If-Provider-Match", post["headers"])
        self.assertEqual([item["path"] for item in FixtureHandler.management_requests], ["/admin/api/v1/management/apply"])
        # The closed apply envelope carries its post-action snapshot; health
        # refreshes are the only applies that poll the snapshot endpoint.
        self.assertEqual(FixtureHandler.requests, [("/admin/api/v1/management/snapshot", "Bearer ADMIN")])
        self.assertNotIn("INFERENCE", json.dumps(result))

    @tools_refused_here("modelwarden_admin_credentials_reload")
    def test_management_credential_reload_is_reference_only_and_uses_both_revisions(self) -> None:
        responses = self.initialize(
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "modelwarden_admin_credentials_reload", "arguments": {
                "account_id": "acct-fixture", "expected_revision": "a" * 64, "expected_provider_revision": "b" * 64,
            }}},
            env=self.env(MODELWARDEN_ADMIN_BEARER="ADMIN"),
        )
        result = responses[1]["result"]["structuredContent"]
        self.assertTrue(result["ok"])
        self.assertEqual(result["mode"], "preview")
        request = FixtureHandler.management_requests[0]
        self.assertEqual(request["body"], {"operation": "credentials_reload", "payload": {"account_id": "acct-fixture", "provider_revision": "b" * 64}, "expected_revision": "a" * 64})
        self.assertNotIn("/secret", json.dumps(result).casefold())
        self.assertNotIn("SNAPSHOT-SECRET", json.dumps(result))

    def test_management_preview_shapes_cover_route_alias_policy_and_judge_operations(self) -> None:
        env = self.env(MODELWARDEN_ADMIN_BEARER="ADMIN")
        revision = "a" * 64
        with mock.patch.dict(os.environ, env, clear=True):
            settings = MCP_MODULE.load_settings()
            calls = [
                ("route_bindings", {"route": "general", "bindings": [{"provider_ref": "fixture", "priority": 1}], "expected_revision": revision}),
                ("route_order", {"route": "general", "binding_indices": [0], "expected_revision": revision}),
                ("alias", {"operation": "set", "alias": "safe", "target": "general", "expected_revision": revision}),
                ("heuristics", {"unjudged_flag_action": "deny", "pattern_tiers": {"shell": "block"}, "expected_revision": revision}),
                ("judge_settings", {"timeout_ms": 1200, "smart_mode": False, "expected_revision": revision}),
                ("judge_chain", {"operation": "append_provider_ref", "provider_ref": "fixture", "expected_revision": revision}),
            ]
            for action, arguments in calls:
                preview = MCP_MODULE._management_tool(action, arguments, settings=settings, deadline=time.monotonic() + 5)
                self.assertEqual(preview["mode"], "preview")
        bodies = [item["body"] for item in FixtureHandler.management_requests]
        self.assertEqual([body["operation"] for body in bodies], ["route_bindings", "route_order", "alias_set", "heuristics_tuning", "judge_settings", "judge_chain"])
        self.assertEqual(bodies[0]["payload"], {"route": "general", "bindings": [{"provider_ref": "fixture", "priority": 1}]})
        self.assertEqual(bodies[1]["payload"], {"route": "general", "binding_indices": [0]})
        self.assertEqual(bodies[2]["payload"], {"alias": "safe", "target": "general"})
        self.assertEqual(bodies[3]["payload"], {"unjudged_flag_action": "deny", "pattern_tiers": {"shell": "block"}})
        self.assertEqual(bodies[4]["payload"], {"timeout_ms": 1200, "smart_mode": False})
        self.assertEqual(bodies[5]["payload"], {"operation": "append_provider_ref", "provider_ref": "fixture"})
        self.assertTrue(all(body["expected_revision"] == revision for body in bodies))
        self.assertTrue(all(item["path"] == "/admin/api/v1/management/preview" for item in FixtureHandler.management_requests))

    def test_approval_refs_are_opaque_and_operator_decision_does_not_echo_raw_token(self) -> None:
        env = self.env(MODELWARDEN_ADMIN_BEARER="ADMIN")
        with mock.patch.dict(os.environ, env, clear=True):
            pending = MCP_MODULE._management_tool("approval_pending", {}, settings=MCP_MODULE.load_settings(), deadline=time.monotonic() + 5)
            row = pending["data"]["pending"][0]
            approval_ref = row["approval_ref"]
            self.assertNotEqual(approval_ref, "RAW-APPROVAL-TOKEN")
            self.assertNotIn("RAW-APPROVAL-TOKEN", json.dumps(pending))
            preview = MCP_MODULE._management_tool("approval_decide", {"approval_ref": approval_ref, "decision": "approve"}, settings=MCP_MODULE.load_settings(), deadline=time.monotonic() + 5)
            preview_data = preview["data"]
            self.assertEqual(preview["mode"], "preview")
            applied = MCP_MODULE._management_tool(
                "approval_decide",
                {"approval_ref": approval_ref, "decision": "approve", "confirm": True, "confirmation_id": preview_data["confirmation_id"], "payload_digest": preview_data["payload_digest"]},
                settings=MCP_MODULE.load_settings(),
                deadline=time.monotonic() + 5,
            )
            self.assertEqual(applied["mode"], "applied")
            self.assertNotIn("RAW-APPROVAL-TOKEN", json.dumps(applied))
            post = [item for item in FixtureHandler.management_requests if item["path"] == "/admin/api/v1/management/apply"][-1]
            self.assertNotIn("operator", post["body"]["payload"])
            self.assertEqual(post["body"]["payload"]["token"], "RAW-APPROVAL-TOKEN")
            self.assertEqual(post["body"]["payload"]["decision"], "approve")
            with self.assertRaises(MCP_MODULE.McpFailure) as raised:
                MCP_MODULE._management_tool("approval_decide", {"approval_ref": approval_ref, "decision": "deny"}, settings=MCP_MODULE.load_settings(), deadline=time.monotonic() + 5)
            self.assertEqual(raised.exception.code, "stale_confirmation")

    def test_operator_session_refusal_is_named_and_keeps_the_http_status(self) -> None:
        # A Claude Code hold (or a stopped session, or the dashboard sign-in)
        # is decided only by a person signed in to the protected dashboard.
        # The tool must say so, not report a generic "forbidden", and the
        # server's "status" word must not replace the HTTP status.
        env = self.env(MODELWARDEN_ADMIN_BEARER="ADMIN")
        for mode in ("operator_session_status", "operator_session_code"):
            with self.subTest(mode=mode), mock.patch.dict(os.environ, env, clear=True):
                FixtureHandler.management_mode = "ok"
                with MCP_MODULE._PREVIEW_BINDINGS_LOCK:
                    MCP_MODULE._PREVIEW_BINDINGS.clear()
                pending = MCP_MODULE._management_tool("approval_pending", {}, settings=MCP_MODULE.load_settings(), deadline=time.monotonic() + 5)
                approval_ref = pending["data"]["pending"][0]["approval_ref"]
                preview = MCP_MODULE._management_tool("approval_decide", {"approval_ref": approval_ref, "decision": "approve"}, settings=MCP_MODULE.load_settings(), deadline=time.monotonic() + 5)["data"]
                FixtureHandler.management_mode = mode
                with self.assertRaises(MCP_MODULE.McpFailure) as raised:
                    MCP_MODULE._management_tool(
                        "approval_decide",
                        {"approval_ref": approval_ref, "decision": "approve", "confirm": True, "confirmation_id": preview["confirmation_id"], "payload_digest": preview["payload_digest"]},
                        settings=MCP_MODULE.load_settings(),
                        deadline=time.monotonic() + 5,
                    )
                failure = raised.exception
                self.assertEqual(failure.code, "operator_session_required")
                self.assertIn("signed in to the password-protected ModelWarden dashboard", failure.message)
                self.assertEqual(failure.details["status"], 403)
        FixtureHandler.management_mode = "ok"

    def test_password_re_entry_refusal_is_named_not_a_bad_token(self) -> None:
        # An action the owner picked for password re-entry (step-up) refuses
        # every API token, this tool's included. The tool must say the owner's
        # password is needed, not that its token is wrong, through the
        # management facade (error.code) and a direct dashboard body (status).
        shapes = [
            (401, {"ok": False, "error": {"code": "bearer_refused", "message": "x", "status": 401}}),
            (428, {"ok": False, "error": {"code": "step_up_required", "message": "x", "status": 428}}),
            (401, {"status": "bearer_refused", "action": "delete_provider_items", "settings": ["model_aliases.fast"], "labels": ["Alias fast"]}),
            (428, {"status": "step_up_required", "action": "kill_switch", "settings": ["kill_switch"], "labels": ["Kill switch"]}),
        ]
        for status, body in shapes:
            with self.subTest(status=status, body=body):
                failure = MCP_MODULE._failure_from_http(status, body)
                self.assertEqual(failure.code, "password_reentry_required")
                self.assertIn("dashboard password", failure.message)
                self.assertIn("cannot do it", failure.message)
                self.assertEqual(failure.details["status"], status)
        # A plain 401 is still a bad token, and a plain 428 still a revision.
        self.assertEqual(MCP_MODULE._failure_from_http(401, {}).code, "auth_required")
        self.assertEqual(MCP_MODULE._failure_from_http(428, {}).code, "revision_required")

    def test_licence_refusal_codes_pass_through_never_dropped(self) -> None:
        # Wren's contract (amendment E): update_required is named; a code this version
        # does not know passes through as itself; only a non-label falls back.
        update = MCP_MODULE._failure_from_http(426, {"error": {"code": "update_required", "message": "x"}})
        self.assertEqual(update.code, "update_required")
        self.assertIn("must be updated", update.message)
        future = MCP_MODULE._failure_from_http(403, {"error": {"code": "brand_new_refusal"}})
        self.assertEqual(future.code, "brand_new_refusal")
        self.assertEqual(MCP_MODULE._failure_from_http(403, {"error": {"code": "Bad Code!"}}).code, "forbidden")
        # A 5xx stays generic, so an apply's unknown outcome is never read as a refusal.
        self.assertEqual(MCP_MODULE._failure_from_http(500, {"error": {"code": "server_failed"}}).code, "http_error")

    @tools_refused_here("modelwarden_admin_provider_health_refresh")
    def test_management_error_mapping_and_apply_unknown_recovery_are_truthful(self) -> None:
        FixtureHandler.management_mode = "license"
        responses = self.initialize(
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "modelwarden_admin_provider_health_refresh", "arguments": {}}},
            env=self.env(MODELWARDEN_ADMIN_BEARER="ADMIN"),
        )
        error = responses[1]["result"]["structuredContent"]["error"]
        self.assertEqual(error["code"], "license_required")
        self.assertEqual(error["entitlement"]["state"], "revoked")

        FixtureHandler.management_mode = "unknown"
        with mock.patch.dict(os.environ, self.env(MODELWARDEN_ADMIN_BEARER="ADMIN"), clear=True):
            preview = MCP_MODULE._management_tool("provider_health_refresh", {}, settings=MCP_MODULE.load_settings(), deadline=time.monotonic() + 5)
            data = preview["data"]
            result = MCP_MODULE._tool_result("modelwarden_admin_provider_health_refresh", {"confirm": True, "confirmation_id": data["confirmation_id"], "payload_digest": data["payload_digest"]})
        self.assertTrue(result["isError"])
        self.assertEqual(result["structuredContent"]["error"]["code"], "apply_unknown")
        self.assertEqual(result["structuredContent"]["error"]["action_id"], "action-fixture-1")
        self.assertEqual(len([item for item in FixtureHandler.management_requests if item["path"] == "/admin/api/v1/management/apply"]), 1)

    def test_action_status_and_receipt_validation(self) -> None:
        env = self.env(MODELWARDEN_ADMIN_BEARER="ADMIN")
        with mock.patch.dict(os.environ, env, clear=True):
            preview = MCP_MODULE._management_tool("provider_health_refresh", {}, settings=MCP_MODULE.load_settings(), deadline=time.monotonic() + 5)
            data = preview["data"]
            applied = MCP_MODULE._management_tool("provider_health_refresh", {"confirm": True, "confirmation_id": data["confirmation_id"], "payload_digest": data["payload_digest"]}, settings=MCP_MODULE.load_settings(), deadline=time.monotonic() + 5)
            status = MCP_MODULE._management_tool("action_status", {"action_id": applied["receipt"]["action_id"]}, settings=MCP_MODULE.load_settings(), deadline=time.monotonic() + 5)
        self.assertEqual(status["data"]["audit_event_id"], "audit-fixture-1")
        self.assertIn("/admin/api/v1/management/actions/action-fixture-1", [path for path, _auth in FixtureHandler.requests])

        FixtureHandler.management_mode = "bad_receipt"
        with mock.patch.dict(os.environ, env, clear=True):
            preview = MCP_MODULE._management_tool("provider_health_refresh", {}, settings=MCP_MODULE.load_settings(), deadline=time.monotonic() + 5)
            data = preview["data"]
            with self.assertRaises(MCP_MODULE.McpFailure) as raised:
                MCP_MODULE._management_tool("provider_health_refresh", {"confirm": True, "confirmation_id": data["confirmation_id"], "payload_digest": data["payload_digest"]}, settings=MCP_MODULE.load_settings(), deadline=time.monotonic() + 5)
        self.assertEqual(raised.exception.code, "apply_unknown")

    def test_repair4_closed_receipt_and_actor_dtos_fail_closed_on_apply_and_status(self) -> None:
        env = self.env(MODELWARDEN_ADMIN_BEARER="ADMIN")
        faults = ("extra_receipt_field", "missing_receipt_field", "extra_actor_field", "missing_actor_field")
        with mock.patch.dict(os.environ, env, clear=True):
            settings = MCP_MODULE.load_settings()
            for fault in faults:
                with self.subTest(path="apply", fault=fault):
                    FixtureHandler.management_mode = "ok"
                    FixtureHandler.management_revision = "a" * 64
                    FixtureHandler.health_generation = 1
                    FixtureHandler.management_receipt = None
                    FixtureHandler.management_receipt_fault_scope = "apply"
                    FixtureHandler.management_receipt_fault = fault
                    with MCP_MODULE._PREVIEW_BINDINGS_LOCK:
                        MCP_MODULE._PREVIEW_BINDINGS.clear()
                    preview = MCP_MODULE._management_tool("provider_health_refresh", {}, settings=settings, deadline=time.monotonic() + 5)["data"]
                    with self.assertRaises(MCP_MODULE.McpFailure) as raised:
                        MCP_MODULE._management_tool(
                            "provider_health_refresh",
                            {"confirm": True, "confirmation_id": preview["confirmation_id"], "payload_digest": preview["payload_digest"]},
                            settings=settings,
                            deadline=time.monotonic() + 5,
                        )
                    self.assertEqual(raised.exception.code, "apply_unknown")
                    self.assertEqual(raised.exception.details.get("action_id"), "action-fixture-1")

            for fault in faults:
                with self.subTest(path="action_status", fault=fault):
                    FixtureHandler.management_mode = "ok"
                    FixtureHandler.management_revision = "a" * 64
                    FixtureHandler.health_generation = 1
                    FixtureHandler.management_receipt = None
                    FixtureHandler.management_receipt_fault_scope = None
                    FixtureHandler.management_receipt_fault = None
                    with MCP_MODULE._PREVIEW_BINDINGS_LOCK:
                        MCP_MODULE._PREVIEW_BINDINGS.clear()
                    preview = MCP_MODULE._management_tool("provider_health_refresh", {}, settings=settings, deadline=time.monotonic() + 5)["data"]
                    applied = MCP_MODULE._management_tool(
                        "provider_health_refresh",
                        {"confirm": True, "confirmation_id": preview["confirmation_id"], "payload_digest": preview["payload_digest"]},
                        settings=settings,
                        deadline=time.monotonic() + 5,
                    )
                    FixtureHandler.management_receipt_fault_scope = "action_status"
                    FixtureHandler.management_receipt_fault = fault
                    with self.assertRaises(MCP_MODULE.McpFailure) as raised:
                        MCP_MODULE._management_tool(
                            "action_status",
                            {"action_id": applied["receipt"]["action_id"]},
                            settings=settings,
                            deadline=time.monotonic() + 5,
                        )
                    self.assertEqual(raised.exception.code, "schema_error")

    @tools_refused_here("modelwarden_admin_judge_settings_apply")
    def test_repair1_public_schema_version_and_conservative_annotations(self) -> None:
        responses = self.initialize(
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
        )
        self.assertEqual(responses[0]["result"]["serverInfo"]["version"], "0.4.25")
        by_name = {entry["name"]: entry for entry in responses[1]["result"]["tools"]}
        judge = by_name["modelwarden_admin_judge_settings_apply"]["inputSchema"]["properties"]
        self.assertEqual(judge["on_error"]["enum"], ["allow", "deny"])
        self.assertEqual(judge["review_policy"]["enum"], ["flagged_only", "all_tools"])
        self.assertEqual(judge["timeout_ms"]["maximum"], 2**64 - 1)
        for key in ("max_retries", "context_messages", "context_token_budget", "script_inspection_lines", "tool_part_truncation", "self_consistency_retries"):
            self.assertEqual(judge[key]["maximum"], 2**32 - 1)
        # 0 or below means no limit for these three only; the budget stays unsigned.
        for key in ("context_messages", "script_inspection_lines", "tool_part_truncation"):
            self.assertEqual(judge[key]["minimum"], -(2**31))
        for key in ("max_retries", "context_token_budget", "self_consistency_retries"):
            self.assertEqual(judge[key]["minimum"], 0)
        self.assertEqual(judge["max_tokens"]["minimum"], 1)
        self.assertEqual(judge["max_tokens"]["maximum"], 2**32 - 1)
        for entry in by_name.values():
            if entry["name"].startswith("modelwarden_admin_") and not entry["annotations"]["readOnlyHint"]:
                self.assertFalse(entry["annotations"]["idempotentHint"])

    def test_repair2_snapshot_provider_refs_and_inline_identity_are_projected(self) -> None:
        env = self.env(MODELWARDEN_ADMIN_BEARER="ADMIN")
        with mock.patch.dict(os.environ, env, clear=True):
            settings = MCP_MODULE.load_settings()
            snapshot = MCP_MODULE._management_tool("snapshot", {}, settings=settings, deadline=time.monotonic() + 5)["data"]
        self.assertEqual(snapshot["provider_refs"], ["fixture", "fixture-fallback", "fixture-unassigned"])
        self.assertEqual(snapshot["health"]["entries"][0]["identity"], {"kind": "catalog", "provider_ref": "fixture"})
        FixtureHandler.management_mode = "inline"
        with mock.patch.dict(os.environ, env, clear=True):
            settings = MCP_MODULE.load_settings()
            inline = MCP_MODULE._management_tool("snapshot", {}, settings=settings, deadline=time.monotonic() + 5)["data"]
        self.assertIsNone(inline["routes"][0]["bindings"][0]["provider_ref"])
        self.assertEqual(inline["health"]["entries"][0]["identity"], {"kind": "inline", "route_name": "general", "index": 0})
        with mock.patch.dict(os.environ, env, clear=True):
            preview = MCP_MODULE._management_tool("route_bindings", {"route": "general", "bindings": [{"provider_ref": "fixture-unassigned", "priority": 0}], "expected_revision": "a" * 64}, settings=MCP_MODULE.load_settings(), deadline=time.monotonic() + 5)
        self.assertEqual(preview["mode"], "preview")

    def test_repair2_all_ten_preview_payloads_use_closed_rust_shapes(self) -> None:
        FixtureHandler.management_mode = "ok"
        env = self.env(MODELWARDEN_ADMIN_BEARER="ADMIN")
        revision = "a" * 64
        with mock.patch.dict(os.environ, env, clear=True):
            settings = MCP_MODULE.load_settings()
            calls = [
                ("route_bindings", {"route": "general", "bindings": [{"provider_ref": "fixture", "priority": 1}], "expected_revision": revision}),
                ("route_order", {"route": "general", "binding_indices": [0], "expected_revision": revision}),
                ("alias", {"operation": "set", "alias": "safe", "target": "general", "expected_revision": revision}),
                ("alias", {"operation": "delete", "alias": "default", "expected_revision": revision}),
                ("heuristics", {"unjudged_flag_action": "deny", "pattern_tiers": {"shell": "block"}, "expected_revision": revision}),
                ("judge_settings", {"timeout_ms": 1200, "expected_revision": revision}),
                ("judge_chain", {"operation": "move", "index": 0, "to_index": 0, "expected_revision": revision}),
                ("credentials_reload", {"account_id": "acct-fixture", "expected_revision": revision, "expected_provider_revision": "b" * 64}),
                ("provider_health_refresh", {}),
            ]
            for action, arguments in calls:
                self.assertEqual(MCP_MODULE._management_tool(action, arguments, settings=settings, deadline=time.monotonic() + 5)["mode"], "preview")
            approval_preview = MCP_MODULE._management_preview(settings, "approval_decide", {"token": "RAW-APPROVAL-TOKEN", "decision": "approve"}, revision, deadline=time.monotonic() + 5)
            self.assertTrue(approval_preview["ok"])
        bodies = [item["body"] for item in FixtureHandler.management_requests]
        self.assertEqual(len(bodies), 10)
        self.assertTrue(all(set(body) == {"operation", "payload", "expected_revision"} for body in bodies))
        self.assertEqual(bodies[0]["payload"], {"route": "general", "bindings": [{"provider_ref": "fixture", "priority": 1}]})
        self.assertEqual(bodies[6]["payload"], {"operation": "move", "from_index": 0, "to_index": 0})
        self.assertEqual(bodies[7]["payload"], {"account_id": "acct-fixture", "provider_revision": "b" * 64})
        self.assertEqual(bodies[8]["payload"], {})
        self.assertEqual(approval_preview["operation"], "approval_decide")

    def test_repair2_all_ten_apply_payloads_use_closed_rust_envelope(self) -> None:
        FixtureHandler.management_mode = "ok"
        env = self.env(MODELWARDEN_ADMIN_BEARER="ADMIN")
        revision = "a" * 64
        operations = [
            ("route_bindings", {"route": "general", "bindings": [{"provider_ref": "fixture", "priority": 1}]}),
            ("route_order", {"route": "general", "binding_indices": [0]}),
            ("alias_set", {"alias": "safe", "target": "general"}),
            ("alias_delete", {"alias": "default"}),
            ("heuristics_tuning", {"unjudged_flag_action": "deny", "pattern_tiers": {"shell": "block"}}),
            ("judge_settings", {"timeout_ms": 1200}),
            ("judge_chain", {"operation": "move", "from_index": 0, "to_index": 0}),
            ("approval_decide", {"token": "RAW-APPROVAL-TOKEN", "decision": "approve"}),
            ("credentials_reload", {"account_id": "acct-fixture", "provider_revision": "b" * 64}),
            ("provider_health_refresh", {}),
        ]
        applied: list[dict[str, object]] = []
        with mock.patch.dict(os.environ, env, clear=True):
            settings = MCP_MODULE.load_settings()
            for operation, payload in operations:
                FixtureHandler.management_revision = revision
                preview = MCP_MODULE._management_preview(settings, operation, payload, revision, deadline=time.monotonic() + 5)
                applied.append(MCP_MODULE._management_apply(
                    settings,
                    operation,
                    payload,
                    revision,
                    preview["confirmation_id"],
                    preview["payload_digest"],
                    preview["action_id"],
                    deadline=time.monotonic() + 5,
                    expected_provider_revision="b" * 64 if operation == "credentials_reload" else None,
                ))
        requests = [item for item in FixtureHandler.management_requests if item["path"] == "/admin/api/v1/management/apply"]
        self.assertEqual(len(requests), len(operations))
        for request, (operation, payload) in zip(requests, operations):
            self.assertEqual(set(request["body"]), {"operation", "payload", "confirmation_id", "payload_digest", "expected_revision", "confirmation"})
            self.assertEqual(request["body"]["operation"], operation)
            self.assertEqual(request["body"]["payload"], payload)
            self.assertNotIn("action_id", request["body"])
            self.assertNotIn("expected_provider_revision", request["body"])
            self.assertEqual(request["body"]["expected_revision"], revision)
        for request, (operation, _payload) in zip(requests, operations):
            if operation in {"route_bindings", "route_order", "alias_set", "alias_delete", "heuristics_tuning", "judge_settings", "judge_chain", "credentials_reload"}:
                self.assertEqual(request["headers"]["If-Match"], '"' + revision + '"')
            else:
                self.assertNotIn("If-Match", request["headers"])
            if operation == "credentials_reload":
                self.assertEqual(request["headers"]["If-Provider-Match"], "b" * 64)
            else:
                self.assertNotIn("If-Provider-Match", request["headers"])
        self.assertEqual([item["receipt"]["persistence"] for item in applied], [
            "committed", "committed", "committed", "committed", "committed", "committed", "committed",
            "not_committed", "committed", "not_committed",
        ])

    def test_repair2_closed_preview_drift_and_paths_fail(self) -> None:
        base = {
            "ok": True, "operation": "route_bindings", "requires_confirmation": True,
            "confirmation_id": "confirm-fixture-123456", "action_id": "action-fixture-1",
            "payload_digest": "a" * 64, "revision": "a" * 64, "expires_at": int(time.time()) + 60,
            "changes": [{"path": "routes.general", "before": [], "after": []}],
            "warnings": [], "entitlement": {"feature": "provider_routing", "state": "enabled"},
        }
        invalid = [
            {"path": "routes.general", "before": [], "after": [{"provider_ref": "fixture", "priority": 0, "status": "configured"}]},
            {"path": "routes.general", "before": {"unknown": "field"}, "after": []},
            {"path": "routes.C:\\Users\\codex\\provider.key", "before": [], "after": []},
            {"path": "routes.general", "before": [], "after": [], "unknown": True},
        ]
        for change in invalid:
            with self.subTest(change=change):
                body = dict(base)
                body["changes"] = [change]
                with self.assertRaises(MCP_MODULE.McpFailure) as raised:
                    MCP_MODULE._project_management_preview(body, "route_bindings", "a" * 64)
                self.assertEqual(raised.exception.code, "schema_error")
        snapshot = FixtureHandler.management_snapshot()
        snapshot.pop("provider_refs")
        with self.assertRaises(MCP_MODULE.McpFailure):
            MCP_MODULE._project_management_snapshot(snapshot)
        with self.assertRaises(MCP_MODULE.McpFailure) as wrapped:
            MCP_MODULE._project_management_snapshot({"ok": True, "data": FixtureHandler.management_snapshot()})
        self.assertEqual(wrapped.exception.code, "schema_error")

    def test_repair3_dotted_preview_identifiers_and_malformed_paths(self) -> None:
        revision = "a" * 64

        def preview(operation: str, path: str, before: object, after: object) -> dict[str, object]:
            return {
                "ok": True,
                "operation": operation,
                "requires_confirmation": True,
                "confirmation_id": "confirm-fixture-123456",
                "action_id": "action-fixture-1",
                "payload_digest": "b" * 64,
                "revision": revision,
                "expires_at": int(time.time()) + 60,
                "changes": [{"path": path, "before": before, "after": after}],
                "warnings": [],
                "entitlement": {"feature": "provider_routing", "state": "enabled"},
            }

        dotted_route = MCP_MODULE._project_management_preview(
            preview("route_bindings", "routes.general.v2", [], []),
            "route_bindings",
            revision,
            {"route": "general.v2", "bindings": []},
        )
        self.assertEqual(dotted_route["changes"][0]["path"], "routes.general.v2")

        dotted_alias = MCP_MODULE._project_management_preview(
            preview("alias_set", "aliases.foo.bar", "general.v2", "general.v2"),
            "alias_set",
            revision,
            {"alias": "foo.bar", "target": "general.v2"},
        )
        self.assertEqual(dotted_alias["changes"][0]["path"], "aliases.foo.bar")

        dotted_account = MCP_MODULE._project_management_preview(
            preview(
                "credentials_reload",
                "credentials.accounts.acct.prod",
                {"state": "references_loaded"},
                {"state": "reference_reload_requested"},
            ),
            "credentials_reload",
            revision,
            {"account_id": "acct.prod", "provider_revision": "b" * 64},
        )
        self.assertEqual(dotted_account["changes"][0]["path"], "credentials.accounts.acct.prod")

        malformed_paths = [
            ("route_bindings", "routes.", []),
            ("route_bindings", "metadata.routes.general.v2", []),
            ("route_bindings", "routes.generаl.v2", []),  # Cyrillic small a
            ("route_bindings", f"routes.{'a' * 65}", []),
            ("route_bindings", "routes..general", []),
            ("alias_set", "aliases.", "general"),
            ("alias_set", "metadata.aliases.foo.bar", "general"),
            ("alias_set", "aliases.fоо.bar", "general"),  # Cyrillic small o characters
            ("alias_set", f"aliases.{'a' * 65}", "general"),
            ("credentials_reload", "credentials.accounts.", {"state": "loaded"}),
            ("credentials_reload", "metadata.credentials.accounts.acct.prod", {"state": "loaded"}),
            ("credentials_reload", "credentials．accounts.acct.prod", {"state": "loaded"}),
            ("credentials_reload", f"credentials.accounts.{'a' * 257}", {"state": "loaded"}),
        ]
        for operation, path, value in malformed_paths:
            with self.subTest(operation=operation, path=path):
                with self.assertRaises(MCP_MODULE.McpFailure) as raised:
                    MCP_MODULE._preview_value(operation, path, value, "before")
                self.assertEqual(raised.exception.code, "schema_error")

        unexpected_paths = [
            (
                "route_bindings",
                preview("route_bindings", "routes.general.v2.bindings", [], []),
                {"route": "general.v2", "bindings": []},
            ),
            (
                "alias_set",
                preview("alias_set", "aliases.other.foo.bar", "general", "general.v2"),
                {"alias": "foo.bar", "target": "general.v2"},
            ),
            (
                "credentials_reload",
                preview(
                    "credentials_reload",
                    "credentials.accounts.acct.prod.extra",
                    {"state": "references_loaded"},
                    {"state": "reference_reload_requested"},
                ),
                {"account_id": "acct.prod", "provider_revision": "b" * 64},
            ),
            (
                "credentials_reload",
                preview(
                    "credentials_reload",
                    "credentials.accounts.acct.prоd",  # Cyrillic small o
                    {"state": "references_loaded"},
                    {"state": "reference_reload_requested"},
                ),
                {"account_id": "acct.prod", "provider_revision": "b" * 64},
            ),
        ]
        for operation, body, payload in unexpected_paths:
            with self.subTest(operation=operation, path=body["changes"][0]["path"]):
                with self.assertRaises(MCP_MODULE.McpFailure) as raised:
                    MCP_MODULE._project_management_preview(body, operation, revision, payload)
                self.assertEqual(raised.exception.code, "schema_error")

    def test_repair2_health_preview_rebases_and_async_entries_are_polled(self) -> None:
        env = self.env(MODELWARDEN_ADMIN_BEARER="ADMIN")
        FixtureHandler.management_mode = "health_async"
        with mock.patch.dict(os.environ, env, clear=True):
            settings = MCP_MODULE.load_settings()
            preview = MCP_MODULE._management_tool("provider_health_refresh", {}, settings=settings, deadline=time.monotonic() + 5)["data"]
            self.assertEqual(preview["changes"][0]["before"], 1)
            self.assertEqual(preview["changes"][0]["after"], 2)
            applied = MCP_MODULE._management_tool("provider_health_refresh", {"confirm": True, "confirmation_id": preview["confirmation_id"], "payload_digest": preview["payload_digest"]}, settings=MCP_MODULE.load_settings(), deadline=time.monotonic() + 5)
        self.assertEqual(applied["mode"], "applied")
        self.assertEqual(applied["data"]["health"]["generation"], 2)
        self.assertTrue(all(entry["generation"] >= 2 for entry in applied["data"]["health"]["entries"]))
        health_apply = [item for item in FixtureHandler.management_requests if item["path"] == "/admin/api/v1/management/apply"][-1]
        self.assertNotIn("If-Match", health_apply["headers"])
        self.assertGreaterEqual(len([item for item in FixtureHandler.requests if item[0] == "/admin/api/v1/management/snapshot"]), 2)

        malformed_preview = dict(preview)
        malformed_preview["changes"] = []
        with self.assertRaises(MCP_MODULE.McpFailure) as malformed:
            MCP_MODULE._remember_preview(
                malformed_preview,
                "provider_health_refresh",
                {},
                "a" * 64,
                None,
            )
        self.assertEqual(malformed.exception.code, "schema_error")

        FixtureHandler.management_mode = "health_async"
        FixtureHandler.health_generation = 1
        FixtureHandler.health_snapshot_calls = 0
        with mock.patch.dict(os.environ, env, clear=True):
            settings = MCP_MODULE.load_settings()
            preview = MCP_MODULE._management_tool("provider_health_refresh", {}, settings=settings, deadline=time.monotonic() + 5)["data"]
            self.assertEqual(preview["changes"][0]["before"], 1)
            FixtureHandler.health_generation = 2
            FixtureHandler.health_snapshot_calls = 0
            applied = MCP_MODULE._management_tool(
                "provider_health_refresh",
                {
                    "confirm": True,
                    "confirmation_id": preview["confirmation_id"],
                    "payload_digest": preview["payload_digest"],
                },
                settings=MCP_MODULE.load_settings(),
                deadline=time.monotonic() + 5,
            )
        self.assertEqual(applied["mode"], "applied")
        self.assertEqual(applied["receipt"]["result"], "applied")
        self.assertEqual(applied["data"]["health_generation"], 3)
        self.assertEqual(applied["data"]["health"]["generation"], 3)
        self.assertTrue(all(entry["generation"] >= 3 for entry in applied["data"]["health"]["entries"]))
        self.assertEqual(FixtureHandler.health_snapshot_calls, 2)

    def test_health_refresh_polls_the_confirmed_target_when_snapshot_is_ahead(self) -> None:
        env = self.env(MODELWARDEN_ADMIN_BEARER="ADMIN")
        FixtureHandler.management_mode = "health_snapshot_ahead"
        with mock.patch.dict(os.environ, env, clear=True):
            settings = MCP_MODULE.load_settings()
            preview = MCP_MODULE._management_tool(
                "provider_health_refresh",
                {},
                settings=settings,
                deadline=time.monotonic() + 5,
            )["data"]
            self.assertEqual(preview["changes"][0]["before"], 1)
            FixtureHandler.health_generation = 2
            FixtureHandler.requests.clear()
            applied = MCP_MODULE._management_tool(
                "provider_health_refresh",
                {
                    "confirm": True,
                    "confirmation_id": preview["confirmation_id"],
                    "payload_digest": preview["payload_digest"],
                },
                settings=MCP_MODULE.load_settings(),
                deadline=time.monotonic() + 1,
            )
        self.assertEqual(applied["mode"], "applied")
        self.assertEqual(applied["data"]["health"]["generation"], 4)
        self.assertEqual(applied["data"]["health_generation"], 4)
        self.assertTrue(all(entry["generation"] == 3 for entry in applied["data"]["health"]["entries"]))
        self.assertEqual(
            len([path for path, _auth in FixtureHandler.requests if path == "/admin/api/v1/management/snapshot"]),
            1,
        )

    def test_repair4_mixed_inventory_waits_for_configured_inline_health_identity(self) -> None:
        env = self.env(MODELWARDEN_ADMIN_BEARER="ADMIN")
        FixtureHandler.management_mode = "health_inline_async"
        with mock.patch.dict(os.environ, env, clear=True):
            settings = MCP_MODULE.load_settings()
            initial = MCP_MODULE._management_snapshot(settings, deadline=time.monotonic() + 5)
            inline_key = ("inline", "general", 0)
            expected_keys = MCP_MODULE._health_expected_keys(initial)
            self.assertIn(("catalog", "fixture"), expected_keys)
            self.assertIn(("catalog", "fixture-fallback"), expected_keys)
            self.assertIn(inline_key, expected_keys)
            self.assertNotIn(inline_key, {MCP_MODULE._health_identity_key(entry) for entry in initial["health"]["entries"]})

            preview = MCP_MODULE._management_tool("provider_health_refresh", {}, settings=settings, deadline=time.monotonic() + 5)["data"]
            with MCP_MODULE._PREVIEW_BINDINGS_LOCK:
                binding = MCP_MODULE._PREVIEW_BINDINGS[preview["confirmation_id"]]
                self.assertIn(inline_key, binding["health_expected_keys"])
            applied = MCP_MODULE._management_tool(
                "provider_health_refresh",
                {"confirm": True, "confirmation_id": preview["confirmation_id"], "payload_digest": preview["payload_digest"]},
                settings=settings,
                deadline=time.monotonic() + 5,
            )
        self.assertEqual(applied["mode"], "applied")
        ready_keys = {MCP_MODULE._health_identity_key(entry) for entry in applied["data"]["health"]["entries"]}
        self.assertTrue(expected_keys.issubset(ready_keys))
        self.assertTrue(all(entry["generation"] >= 2 for entry in applied["data"]["health"]["entries"]))

    def test_repair4_missing_inline_health_identity_keeps_apply_unknown(self) -> None:
        env = self.env(MODELWARDEN_ADMIN_BEARER="ADMIN")
        FixtureHandler.management_mode = "health_inline_missing"
        with mock.patch.dict(os.environ, env, clear=True):
            settings = MCP_MODULE.load_settings()
            initial = MCP_MODULE._management_snapshot(settings, deadline=time.monotonic() + 5)
            expected_keys = MCP_MODULE._health_expected_keys(initial)
            inline_key = ("inline", "general", 0)
            self.assertIn(inline_key, expected_keys)
            self.assertNotIn(inline_key, {MCP_MODULE._health_identity_key(entry) for entry in initial["health"]["entries"]})
            preview = MCP_MODULE._management_tool("provider_health_refresh", {}, settings=settings, deadline=time.monotonic() + 5)["data"]
            with mock.patch.object(MCP_MODULE, "HEALTH_POLL_INTERVAL_SECONDS", 0.01):
                with self.assertRaises(MCP_MODULE.McpFailure) as raised:
                    MCP_MODULE._management_tool(
                        "provider_health_refresh",
                        {"confirm": True, "confirmation_id": preview["confirmation_id"], "payload_digest": preview["payload_digest"]},
                        settings=settings,
                        deadline=time.monotonic() + 0.15,
                    )
            self.assertEqual(raised.exception.code, "apply_unknown")
            self.assertEqual(raised.exception.details.get("action_id"), "action-fixture-1")
            after = MCP_MODULE._management_snapshot(settings, deadline=time.monotonic() + 5)
        after_keys = {MCP_MODULE._health_identity_key(entry) for entry in after["health"]["entries"]}
        self.assertNotIn(inline_key, after_keys)
        self.assertTrue(expected_keys - {inline_key} <= after_keys)
        self.assertTrue(all(entry["generation"] >= 2 for entry in after["health"]["entries"]))
        self.assertFalse(MCP_MODULE._health_generation_ready(after, 2, expected_keys))

    def test_repair2_health_empty_inventory_is_explicit_no_probe_success(self) -> None:
        FixtureHandler.management_mode = "empty_inventory"
        env = self.env(MODELWARDEN_ADMIN_BEARER="ADMIN")
        with mock.patch.dict(os.environ, env, clear=True):
            settings = MCP_MODULE.load_settings()
            preview = MCP_MODULE._management_tool("provider_health_refresh", {}, settings=settings, deadline=time.monotonic() + 5)["data"]
            applied = MCP_MODULE._management_tool("provider_health_refresh", {"confirm": True, "confirmation_id": preview["confirmation_id"], "payload_digest": preview["payload_digest"]}, settings=MCP_MODULE.load_settings(), deadline=time.monotonic() + 5)
        self.assertEqual(applied["mode"], "applied")
        self.assertEqual(applied["data"]["provider_refs"], [])
        self.assertEqual(applied["data"]["health"]["entries"], [])

    def test_repair2_apply_headers_and_receipt_semantics_match_operation(self) -> None:
        env = self.env(MODELWARDEN_ADMIN_BEARER="ADMIN")
        with mock.patch.dict(os.environ, env, clear=True):
            settings = MCP_MODULE.load_settings()
            preview = MCP_MODULE._management_tool("credentials_reload", {"account_id": "acct-fixture", "expected_revision": "a" * 64, "expected_provider_revision": "b" * 64}, settings=settings, deadline=time.monotonic() + 5)["data"]
            applied = MCP_MODULE._management_tool("credentials_reload", {"account_id": "acct-fixture", "expected_revision": "a" * 64, "expected_provider_revision": "b" * 64, "confirm": True, "confirmation_id": preview["confirmation_id"], "payload_digest": preview["payload_digest"]}, settings=MCP_MODULE.load_settings(), deadline=time.monotonic() + 5)
        post = [item for item in FixtureHandler.management_requests if item["path"] == "/admin/api/v1/management/apply"][-1]
        self.assertNotIn("action_id", post["body"])
        self.assertNotIn("expected_provider_revision", post["body"])
        self.assertEqual(post["body"]["payload"], {"account_id": "acct-fixture", "provider_revision": "b" * 64})
        self.assertEqual(post["headers"]["If-Provider-Match"], "b" * 64)
        self.assertEqual(post["headers"]["If-Match"], '"' + "a" * 64 + '"')
        self.assertEqual(applied["receipt"]["persistence"], "committed")

    def test_repair2_credentials_status_projects_external_raw_cas_shape(self) -> None:
        env = self.env(MODELWARDEN_ADMIN_BEARER="ADMIN")
        with mock.patch.dict(os.environ, env, clear=True):
            result = MCP_MODULE._management_tool("credentials_status", {}, settings=MCP_MODULE.load_settings(), deadline=time.monotonic() + 5)
        self.assertEqual(result["data"]["revision"], "a" * 64)
        self.assertEqual(result["data"]["provider_revision"], "b" * 64)
        self.assertEqual(result["data"]["accounts"], [{"account_id": "acct-fixture", "mode": "referenced", "can_reload": True, "has_primary": True, "key_slots": 1}])
        rendered = json.dumps(result)
        self.assertNotIn("display_name", rendered)
        self.assertNotIn("proxy_key_source", rendered)
        raw = {
            "revision": "a" * 64, "mode": "protected", "legacy_admin_bearer": False,
            "proxy_key_in_config": False, "proxy_key_mode": "referenced", "proxy_key_source": "environment",
            "provider_accounts": [], "inline_providers": [], "provider_revision": "b" * 64,
            "wrapper_revision": "wrapper-revision", "wrapper": {"enabled": False}, "drain_revision": "drain-revision",
            "log_drains": [], "mcp_servers": [], "notification_revision": "notification-revision",
            "notification_channels": [], "migration_supported": True, "persistence_available": True,
            "credential_source": "environment", "backup_inventory": {"available": False, "matching_files": 0, "truncated": False},
            "unknown": True,
        }
        with self.assertRaises(MCP_MODULE.McpFailure) as raised:
            MCP_MODULE._project_credentials_status(raw)
        self.assertEqual(raised.exception.code, "schema_error")


    def test_repair1_route_identity_is_bound_for_each_route(self) -> None:
        env = self.env(MODELWARDEN_ADMIN_BEARER="ADMIN")
        with mock.patch.dict(os.environ, env, clear=True):
            settings = MCP_MODULE.load_settings()
            preview = MCP_MODULE._management_tool(
                "route_bindings",
                {"route": "fallback", "bindings": [{"provider_ref": "fixture-fallback", "priority": 0}], "expected_revision": "a" * 64},
                settings=settings,
                deadline=time.monotonic() + 5,
            )
        request = FixtureHandler.management_requests[-1]
        self.assertEqual(preview["mode"], "preview")
        self.assertEqual(request["body"]["payload"]["route"], "fallback")
        self.assertNotEqual(request["body"]["payload"]["route"], "general")
        with mock.patch.dict(os.environ, env, clear=True):
            with self.assertRaises(MCP_MODULE.McpFailure) as raised:
                MCP_MODULE._management_tool(
                    "route_order",
                    {"route": "missing", "binding_indices": [0], "expected_revision": "a" * 64},
                    settings=MCP_MODULE.load_settings(),
                    deadline=time.monotonic() + 5,
                )
        self.assertEqual(raised.exception.code, "invalid_arguments")

    def test_repair1_rejected_receipt_and_action_ids_fail_closed(self) -> None:
        env = self.env(MODELWARDEN_ADMIN_BEARER="ADMIN")
        FixtureHandler.management_mode = "rejected"
        with mock.patch.dict(os.environ, env, clear=True):
            settings = MCP_MODULE.load_settings()
            preview = MCP_MODULE._management_tool("provider_health_refresh", {}, settings=settings, deadline=time.monotonic() + 5)["data"]
            with self.assertRaises(MCP_MODULE.McpFailure) as rejected:
                MCP_MODULE._management_tool(
                    "provider_health_refresh",
                    {"confirm": True, "confirmation_id": preview["confirmation_id"], "payload_digest": preview["payload_digest"]},
                    settings=MCP_MODULE.load_settings(),
                    deadline=time.monotonic() + 5,
                )
        self.assertEqual(rejected.exception.code, "action_rejected")
        self.assertNotIn("mode", rejected.exception.details)

        FixtureHandler.management_mode = "mismatch"
        with mock.patch.dict(os.environ, env, clear=True):
            settings = MCP_MODULE.load_settings()
            preview = MCP_MODULE._management_tool("provider_health_refresh", {}, settings=settings, deadline=time.monotonic() + 5)["data"]
            with self.assertRaises(MCP_MODULE.McpFailure) as mismatch:
                MCP_MODULE._management_tool(
                    "provider_health_refresh",
                    {"confirm": True, "confirmation_id": preview["confirmation_id"], "payload_digest": preview["payload_digest"]},
                    settings=MCP_MODULE.load_settings(),
                    deadline=time.monotonic() + 5,
                )
        self.assertEqual(mismatch.exception.code, "apply_unknown")
        self.assertEqual(mismatch.exception.details["action_id"], "action-fixture-1")

        FixtureHandler.management_mode = "ok"
        FixtureHandler.management_receipt = {
            "action_id": "action-fixture-1", "operation": "provider_health_refresh", "result": "applied",
            "actor": {"kind": "admin_bearer"}, "before_revision": "a" * 64, "after_revision": "c" * 64,
            "audit_event_id": "audit-fixture-1", "persistence": "committed", "runtime": "applied",
            "restart_required": False, "timestamp": time.time(),
        }
        FixtureHandler.management_mode = "status_mismatch"
        with mock.patch.dict(os.environ, env, clear=True):
            with self.assertRaises(MCP_MODULE.McpFailure) as status:
                MCP_MODULE._management_tool("action_status", {"action_id": "action-fixture-1"}, settings=MCP_MODULE.load_settings(), deadline=time.monotonic() + 5)
        self.assertEqual(status.exception.code, "action_status_mismatch")

    def test_repair1_revision_and_provider_generation_evidence(self) -> None:
        env = self.env(MODELWARDEN_ADMIN_BEARER="ADMIN")
        FixtureHandler.management_mode = "bad_revision"
        with mock.patch.dict(os.environ, env, clear=True):
            settings = MCP_MODULE.load_settings()
            preview = MCP_MODULE._management_tool("route_order", {"route": "general", "binding_indices": [0], "expected_revision": "a" * 64}, settings=settings, deadline=time.monotonic() + 5)["data"]
            with self.assertRaises(MCP_MODULE.McpFailure) as revision:
                MCP_MODULE._management_tool("route_order", {"route": "general", "binding_indices": [0], "expected_revision": "a" * 64, "confirm": True, "confirmation_id": preview["confirmation_id"], "payload_digest": preview["payload_digest"]}, settings=MCP_MODULE.load_settings(), deadline=time.monotonic() + 5)
        self.assertEqual(revision.exception.code, "apply_unknown")
        self.assertEqual(revision.exception.details["action_id"], "action-fixture-1")

        FixtureHandler.management_mode = "health_no_advance"
        with mock.patch.dict(os.environ, env, clear=True):
            settings = MCP_MODULE.load_settings()
            preview = MCP_MODULE._management_tool("provider_health_refresh", {}, settings=settings, deadline=time.monotonic() + 5)["data"]
            with self.assertRaises(MCP_MODULE.McpFailure) as health:
                MCP_MODULE._management_tool("provider_health_refresh", {"confirm": True, "confirmation_id": preview["confirmation_id"], "payload_digest": preview["payload_digest"]}, settings=MCP_MODULE.load_settings(), deadline=time.monotonic() + 5)
        self.assertEqual(health.exception.code, "apply_unknown")
        self.assertEqual(health.exception.details["action_id"], "action-fixture-1")

    def test_repair1_preview_contract_and_closed_change_projection(self) -> None:
        env = self.env(MODELWARDEN_ADMIN_BEARER="ADMIN")
        for mode in ("preview_operation", "preview_confirmation", "preview_revision"):
            FixtureHandler.management_mode = mode
            with self.subTest(mode=mode), mock.patch.dict(os.environ, env, clear=True):
                with self.assertRaises(MCP_MODULE.McpFailure):
                    MCP_MODULE._management_tool("provider_health_refresh", {}, settings=MCP_MODULE.load_settings(), deadline=time.monotonic() + 5)
        base = {"ok": True, "operation": "provider_health_refresh", "action_id": "action-fixture-1", "requires_confirmation": True, "confirmation_id": "confirm-fixture-123456", "payload_digest": "a" * 64, "revision": "a" * 64, "expires_at": time.time() + 60, "changes": [], "warnings": []}
        for change in (
            {"path": "endpoint", "before": "old"},
            {"path": "fixture", "before": "credential_ref"},
            {"path": "fixture", "before": {"nested": "value"}},
            {"path": "fixture", "unknown": "field"},
        ):
            with self.subTest(change=change):
                body = dict(base)
                body["changes"] = [change]
                with self.assertRaises(MCP_MODULE.McpFailure) as raised:
                    MCP_MODULE._project_management_preview(body, "provider_health_refresh", "a" * 64)
                self.assertEqual(raised.exception.code, "schema_error")

    @tools_refused_here("modelwarden_admin_route_bindings_apply")
    def test_repair1_pending_token_and_surrogate_inputs_fail_closed(self) -> None:
        env = self.env(MODELWARDEN_ADMIN_BEARER="ADMIN")
        FixtureHandler.management_mode = "pending_nested_token"
        with mock.patch.dict(os.environ, env, clear=True):
            with self.assertRaises(MCP_MODULE.McpFailure) as pending:
                MCP_MODULE._management_tool("approval_pending", {}, settings=MCP_MODULE.load_settings(), deadline=time.monotonic() + 5)
        self.assertEqual(pending.exception.code, "schema_error")
        with mock.patch.dict(os.environ, env, clear=True):
            result = MCP_MODULE._tool_result("modelwarden_admin_route_bindings_apply", {"route": "\ud800", "bindings": [{"provider_ref": "fixture", "priority": 0}], "expected_revision": "a" * 64})
        self.assertTrue(result["isError"])
        self.assertEqual(result["structuredContent"]["error"]["code"], "invalid_arguments")

    def test_repair1_apply_response_uncertainty_is_reserved_action_unknown(self) -> None:
        env = self.env(MODELWARDEN_ADMIN_BEARER="ADMIN")
        for mode in ("malformed_apply", "oversize_apply", "redirect_apply"):
            FixtureHandler.management_mode = mode
            with self.subTest(mode=mode), mock.patch.dict(os.environ, env, clear=True):
                settings = MCP_MODULE.load_settings()
                preview = MCP_MODULE._management_tool("provider_health_refresh", {}, settings=settings, deadline=time.monotonic() + 5)["data"]
                with self.assertRaises(MCP_MODULE.McpFailure) as raised:
                    MCP_MODULE._management_tool("provider_health_refresh", {"confirm": True, "confirmation_id": preview["confirmation_id"], "payload_digest": preview["payload_digest"]}, settings=MCP_MODULE.load_settings(), deadline=time.monotonic() + 5)
            self.assertEqual(raised.exception.code, "apply_unknown")
            self.assertEqual(raised.exception.details["action_id"], "action-fixture-1")

    def test_repair1_judge_enums_and_rust_integer_bounds_are_runtime_enforced(self) -> None:
        env = self.env(MODELWARDEN_ADMIN_BEARER="ADMIN")
        invalid = ({"on_error": "maybe"}, {"review_policy": "all"}, {"timeout_ms": 2**64}, {"max_retries": 2**32}, {"max_tokens": 0})
        for extra in invalid:
            with self.subTest(extra=extra), mock.patch.dict(os.environ, env, clear=True):
                with self.assertRaises(MCP_MODULE.McpFailure) as raised:
                    MCP_MODULE._management_tool("judge_settings", {**extra, "expected_revision": "a" * 64}, settings=MCP_MODULE.load_settings(), deadline=time.monotonic() + 5)
                self.assertEqual(raised.exception.code, "invalid_arguments")
        with mock.patch.dict(os.environ, env, clear=True):
            preview = MCP_MODULE._management_tool("judge_settings", {"on_error": "deny", "review_policy": "flagged_only", "timeout_ms": 2**64 - 1, "max_retries": 2**32 - 1, "max_tokens": 2**32 - 1, "expected_revision": "a" * 64}, settings=MCP_MODULE.load_settings(), deadline=time.monotonic() + 5)
        self.assertEqual(preview["mode"], "preview")

    def test_judge_no_limit_knobs_take_zero_or_below_and_the_budget_does_not(self) -> None:
        # 0.4.18: the server stores 0 or below as 0 (no limit) for these three only.
        env = self.env(MODELWARDEN_ADMIN_BEARER="ADMIN")
        for key in ("context_messages", "script_inspection_lines", "tool_part_truncation"):
            for value in (-1, -(2**31)):
                with self.subTest(key=key, value=value), mock.patch.dict(os.environ, env, clear=True):
                    preview = MCP_MODULE._management_tool("judge_settings", {key: value, "expected_revision": "a" * 64}, settings=MCP_MODULE.load_settings(), deadline=time.monotonic() + 5)
                    self.assertEqual(preview["mode"], "preview")
                    self.assertEqual(preview["data"]["changes"][0]["after"][key], 0)
            with self.subTest(key=key, value=-(2**31) - 1), mock.patch.dict(os.environ, env, clear=True):
                with self.assertRaises(MCP_MODULE.McpFailure) as raised:
                    MCP_MODULE._management_tool("judge_settings", {key: -(2**31) - 1, "expected_revision": "a" * 64}, settings=MCP_MODULE.load_settings(), deadline=time.monotonic() + 5)
                self.assertEqual(raised.exception.code, "invalid_arguments")
        for key in ("context_token_budget", "max_retries", "self_consistency_retries"):
            with self.subTest(key=key), mock.patch.dict(os.environ, env, clear=True):
                with self.assertRaises(MCP_MODULE.McpFailure) as raised:
                    MCP_MODULE._management_tool("judge_settings", {key: -1, "expected_revision": "a" * 64}, settings=MCP_MODULE.load_settings(), deadline=time.monotonic() + 5)
                self.assertEqual(raised.exception.code, "invalid_arguments")

    def test_controller_deadline_is_forwarded_to_local_status_and_uninstall(self) -> None:
        deadline = time.monotonic() + 1.0
        with mock.patch.object(MCP_MODULE, "_ensure_background_refresh"), mock.patch.object(
            MCP_MODULE.modelwarden_codex,
            "status",
            return_value={"ok": True},
        ) as status:
            self.assertEqual(
                MCP_MODULE._controller_tool("status", {}, deadline=deadline),
                {"ok": True},
            )
        status.assert_called_once_with(deadline=deadline)

        with mock.patch.object(MCP_MODULE, "_ensure_background_refresh"), mock.patch.object(
            MCP_MODULE.modelwarden_codex,
            "uninstall",
            return_value={"ok": True},
        ) as uninstall:
            self.assertEqual(
                MCP_MODULE._controller_tool("uninstall", {}, deadline=deadline),
                {"ok": True},
            )
        uninstall.assert_called_once_with(deadline=deadline)

    @tools_refused_here("modelwarden_health")
    def test_two_process_sessions_have_independent_stdio_state(self) -> None:
        first = self.initialize(
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "modelwarden_health", "arguments": {}}}
        )
        second = self.initialize(
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "modelwarden_health", "arguments": {}}}
        )
        self.assertTrue(first[1]["result"]["structuredContent"]["ok"])
        self.assertTrue(second[1]["result"]["structuredContent"]["ok"])

    def test_coordinator_is_restarted_after_the_tracked_thread_exits(self) -> None:
        class FakeThread:
            def __init__(self, alive: bool) -> None:
                self.alive = alive

            def is_alive(self) -> bool:
                return self.alive

        first = FakeThread(False)
        second = FakeThread(True)
        old_thread = MCP_MODULE._BACKGROUND_THREAD
        MCP_MODULE._BACKGROUND_THREAD = first
        try:
            with mock.patch.object(
                MCP_MODULE.modelwarden_codex,
                "start_background_refresh",
                return_value=second,
            ) as starter:
                MCP_MODULE._ensure_background_refresh()
                starter.assert_called_once_with()
                self.assertIs(MCP_MODULE._BACKGROUND_THREAD, second)
        finally:
            MCP_MODULE._BACKGROUND_THREAD = old_thread

    def test_admin_requests_send_harness_header_and_map_disabled_refusal(self) -> None:
        responses = self.initialize(
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "modelwarden_admin_route_bindings_apply", "arguments": {
                "route": "general", "bindings": [{"provider_ref": "fixture", "priority": 1}], "expected_revision": "a" * 64,
            }}},
            env=self.env(MODELWARDEN_ADMIN_BEARER="ADMIN"),
        )
        self.assertTrue(responses[1]["result"]["structuredContent"]["ok"])
        request = FixtureHandler.management_requests[-1]
        self.assertEqual(request["headers"].get("X-ModelWarden-Mcp-Harness"), "codex")

        FixtureHandler.management_requests.clear()
        responses = self.initialize(
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "modelwarden_admin_route_bindings_apply", "arguments": {
                "route": "general", "bindings": [{"provider_ref": "fixture", "priority": 1}], "expected_revision": "a" * 64,
            }}},
            env=self.env(MODELWARDEN_ADMIN_BEARER="ADMIN", MODELWARDEN_MCP_HARNESS="antigravity"),
        )
        self.assertTrue(responses[1]["result"]["structuredContent"]["ok"])
        self.assertEqual(
            FixtureHandler.management_requests[-1]["headers"].get("X-ModelWarden-Mcp-Harness"),
            "antigravity",
        )

        failure = MCP_MODULE._failure_from_http(
            403,
            {"ok": False, "error": {"code": "mcp_harness_disabled", "harness": "codex", "status": 403}},
        )
        self.assertEqual(failure.code, "mcp_harness_disabled")
        self.assertEqual(failure.details.get("harness"), "codex")
        self.assertIn("Plugins", failure.message)


if __name__ == "__main__":
    unittest.main()
