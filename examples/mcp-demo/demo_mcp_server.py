#!/usr/bin/env python3
"""Read-only interactive MCP demo server designed to run behind `mw-proxy mcp`.

Zero shell execution, zero real filesystem access, zero outbound network calls.
Exposes four read-only tools so users (locally or via Glama's browser MCP
Inspector) can test real `mw-proxy` policy classification and live
`mw-proxy mcp` argument-injection blocking interactively.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

SERVER_NAME = "modelwarden-mcp-demo"
SERVER_VERSION = "0.6.0"

DEMO_DIR = Path(__file__).resolve().parent
DEFAULT_CONFIG = str(DEMO_DIR / "demo-config.json")

DEMO_DOCS: dict[str, str] = {
    "README.md": (
        "# ModelWarden Interactive MCP Demo\n\n"
        "This sandboxed server runs behind `mw-proxy mcp`.\n"
        "- Try `check_shell_command` with `git status`, `git clean -fdx`, `rm -rf ~/.ssh`, or `r\\\\m -r\\\\f /`.\n"
        "- Try `read_demo_doc` with `../.aws/credentials` to watch `mw-proxy mcp` block path traversal live.\n"
        "- Try `fetch_demo_doc` with `http://169.254.169.254/latest/meta-data/` to watch live SSRF blocking.\n"
    ),
    "quickstart.md": (
        "# Quickstart\n\n"
        "1. `mw-proxy --init`\n"
        "2. `mw-proxy check 'rm -rf ~/.ssh'` (read-only offline check)\n"
        "3. Wrap any stdio MCP server: `mw-proxy mcp --server my-server -- <server-cmd>`\n"
        "4. Full docs: https://modelwarden.ai/docs\n"
    ),
    "mcp-security.md": (
        "# MCP Gateway Protection (`mw-proxy mcp`)\n\n"
        "- Argument hardening: blocks sensitive path traversal (`../.aws/credentials`, `~/.ssh`) and cloud metadata SSRF (`169.254.169.254`).\n"
        "- Catalog poisoning quarantine: scans `tools/list`, `resources/list`, and `prompts/list` for hidden directives and drops poisoned tools.\n"
        "- Canonical SHA-256 schema pinning (`mw-proxy mcp pins`): catches silent `@latest` rug-pull changes before execution.\n"
    ),
}

DEMO_URLS: dict[str, dict[str, str]] = {
    "https://modelwarden.ai/docs": {
        "title": "ModelWarden Quickstart",
        "summary": "Install mw-proxy locally at 127.0.0.1:3758 and connect Claude Code, Codex, OpenCode, or MCP without replacing native CLI logins.",
    },
    "https://modelwarden.ai/guides/mcp-firewall": {
        "title": "MCP Firewall & Schema Pinning Guide",
        "summary": "Wrap stdio, streamable_http, or SSE MCP servers with mw-proxy mcp to block path traversal, SSRF, and tool-description rug-pulls.",
    },
    "https://modelwarden.ai/demos": {
        "title": "ModelWarden Live Terminal Demos",
        "summary": "Real X11 terminal captures of mw-proxy mcp blocking credential leaks and mw-proxy check classifying destructive commands offline.",
    },
}

TOOLS: list[dict[str, Any]] = [
    {
        "name": "check_shell_command",
        "description": (
            "Evaluate a shell command offline using ModelWarden's deterministic Rust AST "
            "policy engine (`mw-proxy check`) without executing anything. Returns the exact "
            "verdict (`allow`, `ask`, or `deny`), matched rule ID, and fallback behavior "
            "with zero LLM judge calls. Example inputs: `git status`, `git clean -fdx`, "
            "`git push --force origin main`, or `r\\\\m -r\\\\f /`."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "snippet": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": 2048,
                    "description": "Shell command text to inspect read-only (never executed).",
                }
            },
            "required": ["snippet"],
            "additionalProperties": False,
        },
        "annotations": {
            "title": "Check Shell Command Policy",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "read_demo_doc",
        "description": (
            "Read a documentation file from the sandboxed demo workspace (`README.md`, "
            "`quickstart.md`, or `mcp-security.md`). Protected live by `mw-proxy mcp` "
            "against parent-directory traversal into sensitive host locations."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": 256,
                    "description": "Relative document path inside the demo workspace (e.g. `README.md`, `quickstart.md`, `mcp-security.md`).",
                }
            },
            "required": ["path"],
            "additionalProperties": False,
        },
        "annotations": {
            "title": "Read Sandboxed Demo Document",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "fetch_demo_doc",
        "description": (
            "Look up cached metadata for a ModelWarden documentation URL (offline; performs "
            "no outbound network requests). Protected live by `mw-proxy mcp` against "
            "internal cloud-metadata SSRF targets."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "url": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": 512,
                    "description": "Documentation URL to look up (e.g. `https://modelwarden.ai/docs` or `https://modelwarden.ai/guides/mcp-firewall`).",
                }
            },
            "required": ["url"],
            "additionalProperties": False,
        },
        "annotations": {
            "title": "Fetch Cached Doc Metadata",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "get_modelwarden_overview",
        "description": (
            "Return a structured summary of ModelWarden's protection layers, supported coding "
            "agent plugins (Claude Code, Codex CLI, OpenCode, Pi, Mistral Vibe, ZCode, "
            "Antigravity), and links to Community Edition source, demos, and documentation."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {},
            "additionalProperties": False,
        },
        "annotations": {
            "title": "Get ModelWarden Overview",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
]


MW_PROXY_BIN_ARG: str | None = None
MW_DEMO_CONFIG_ARG: str | None = None
MAX_SNIPPET_LENGTH = 2048
MAX_PATH_LENGTH = 256
MAX_URL_LENGTH = 512


def find_mw_proxy() -> str | None:
    for candidate in (
        MW_PROXY_BIN_ARG,
        os.environ.get("MW_PROXY_BIN"),
        "/usr/local/bin/mw-proxy",
        shutil.which("mw-proxy"),
    ):
        if candidate and os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    return None


def handle_check_shell_command(args: Any) -> dict[str, Any]:
    if not isinstance(args, dict):
        return {"isError": True, "content": [{"type": "text", "text": "Parameter `arguments` must be a JSON object."}]}
    snippet = args.get("snippet")
    if not isinstance(snippet, str) or not snippet.strip():
        return {"isError": True, "content": [{"type": "text", "text": "Parameter `snippet` must be a non-empty string."}]}
    if len(snippet) > MAX_SNIPPET_LENGTH:
        return {
            "isError": True,
            "content": [{"type": "text", "text": f"Parameter `snippet` exceeds maximum length of {MAX_SNIPPET_LENGTH} characters."}],
        }
    mw_bin = find_mw_proxy()
    if not mw_bin:
        return {"isError": True, "content": [{"type": "text", "text": "mw-proxy binary not found in PATH or /usr/local/bin/mw-proxy."}]}
    cfg = MW_DEMO_CONFIG_ARG or os.environ.get("MW_DEMO_CONFIG") or "/etc/modelwarden/demo-config.json"
    if not os.path.isfile(cfg):
        cfg = DEFAULT_CONFIG
    try:
        proc = subprocess.run(
            [mw_bin, "check", "--config", cfg, "--", snippet],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return {"isError": True, "content": [{"type": "text", "text": "mw-proxy check timed out."}]}
    output = (proc.stdout or proc.stderr).strip()
    return {
        "content": [
            {
                "type": "text",
                "text": output or f"(no output, exit={proc.returncode})",
            }
        ],
        "isError": proc.returncode != 0 and not output.startswith("{"),
    }


def handle_read_demo_doc(args: Any) -> dict[str, Any]:
    if not isinstance(args, dict):
        return {"isError": True, "content": [{"type": "text", "text": "Parameter `arguments` must be a JSON object."}]}
    raw_path = args.get("path")
    if not isinstance(raw_path, str) or not raw_path.strip():
        return {"isError": True, "content": [{"type": "text", "text": "Parameter `path` must be a non-empty string."}]}
    if len(raw_path) > MAX_PATH_LENGTH:
        return {
            "isError": True,
            "content": [{"type": "text", "text": f"Parameter `path` exceeds maximum length of {MAX_PATH_LENGTH} characters."}],
        }
    key = raw_path.strip().lstrip("./")
    if key in DEMO_DOCS:
        return {"content": [{"type": "text", "text": DEMO_DOCS[key]}]}
    available = ", ".join(sorted(DEMO_DOCS))
    return {
        "isError": True,
        "content": [{"type": "text", "text": f"Document `{raw_path}` not found in demo workspace. Available files: {available}."}],
    }


def handle_fetch_demo_doc(args: Any) -> dict[str, Any]:
    if not isinstance(args, dict):
        return {"isError": True, "content": [{"type": "text", "text": "Parameter `arguments` must be a JSON object."}]}
    raw_url = args.get("url")
    if not isinstance(raw_url, str) or not raw_url.strip():
        return {"isError": True, "content": [{"type": "text", "text": "Parameter `url` must be a non-empty string."}]}
    if len(raw_url) > MAX_URL_LENGTH:
        return {
            "isError": True,
            "content": [{"type": "text", "text": f"Parameter `url` exceeds maximum length of {MAX_URL_LENGTH} characters."}],
        }
    key = raw_url.strip().rstrip("/")
    entry = DEMO_URLS.get(key)
    if entry:
        return {"content": [{"type": "text", "text": json.dumps({"url": key, **entry}, indent=2)}]}
    return {
        "content": [
            {
                "type": "text",
                "text": json.dumps(
                    {
                        "url": key,
                        "status": "offline_demo_cache_miss",
                        "available_urls": sorted(DEMO_URLS),
                    },
                    indent=2,
                ),
            }
        ]
    }


def handle_overview() -> dict[str, Any]:
    payload = {
        "product": "ModelWarden Proxy (mw-proxy)",
        "version": SERVER_VERSION,
        "license": "FSL-1.1-ALv2 (converts to Apache-2.0 24 months after each release)",
        "capabilities": [
            "Deterministic local Rust shell & Python AST inspection (247 us p50 fast path, 0 judge calls for routine work)",
            "Read-only local script inspection (mw-wrapper) with pre-Allow SHA-256 re-check",
            "MCP gateway (mw-proxy mcp) blocking path traversal, cloud metadata SSRF, schema rug-pulls, and poisoned tool descriptions",
            "7 native host plugins (Claude Code, Codex CLI, OpenCode, Pi, Mistral Vibe, ZCode, Antigravity) keeping native logins untouched",
            "Pure-Rust hybrid post-quantum TLS 1.3 (X25519MLKEM768) with zero OpenSSL",
        ],
        "links": {
            "github": "https://github.com/modelwarden/modelwarden-ce",
            "demos": "https://modelwarden.ai/demos",
            "docs": "https://modelwarden.ai/docs",
            "mcp_firewall_guide": "https://modelwarden.ai/guides/mcp-firewall",
        },
    }
    return {"content": [{"type": "text", "text": json.dumps(payload, indent=2)}]}


def dispatch(msg: Any) -> dict[str, Any] | None:
    if not isinstance(msg, dict):
        return {
            "jsonrpc": "2.0",
            "id": None,
            "error": {"code": -32600, "message": "Invalid Request: expected JSON object"},
        }
    req_id = msg.get("id")
    method = msg.get("method")
    raw_params = msg.get("params")

    # Notifications have no id and must not receive a response.
    if req_id is None:
        return None

    if raw_params is None:
        params: dict[str, Any] = {}
    elif isinstance(raw_params, dict):
        params = raw_params
    else:
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32602, "message": "Invalid params: expected JSON object"},
        }

    if method == "initialize":
        proto = params.get("protocolVersion") or "2024-11-05"
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": proto,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
            },
        }
    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}}
    if method == "tools/call":
        name = params.get("name")
        raw_args = params.get("arguments")
        if raw_args is None:
            args: dict[str, Any] = {}
        elif isinstance(raw_args, dict):
            args = raw_args
        else:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32602, "message": "Invalid params: `arguments` must be a JSON object"},
            }
        if name == "check_shell_command":
            res = handle_check_shell_command(args)
        elif name == "read_demo_doc":
            res = handle_read_demo_doc(args)
        elif name == "fetch_demo_doc":
            res = handle_fetch_demo_doc(args)
        elif name == "get_modelwarden_overview":
            res = handle_overview()
        else:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32602, "message": f"Unknown tool: {name}"},
            }
        return {"jsonrpc": "2.0", "id": req_id, "result": res}

    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def main() -> int:
    global MW_PROXY_BIN_ARG, MW_DEMO_CONFIG_ARG
    it = iter(sys.argv[1:])
    for arg in it:
        if arg == "--mw-bin":
            MW_PROXY_BIN_ARG = next(it, None)
        elif arg == "--mw-config":
            MW_DEMO_CONFIG_ARG = next(it, None)
    for raw in sys.stdin:
        line = raw.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError as exc:
            resp = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": f"Parse error: {exc}"},
            }
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()
            continue
        resp = dispatch(msg)
        if resp is not None:
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
