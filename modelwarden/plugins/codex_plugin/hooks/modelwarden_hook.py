#!/usr/bin/env python3
"""ModelWarden Codex plugin: PreToolUse and PostToolUse hooks (hooks mode).


Usage: modelwarden_hook.py pre-tool-use | tool-outcome   (hook JSON on stdin)

``pre-tool-use`` sends the tool call Codex is about to run to the local ModelWarden
proxy (POST /v1/hooks/tool-call, client "codex") and returns the verdict as Codex's
native PreToolUse permission result. Codex's own model traffic is never touched.
``tool-outcome`` (PostToolUse) reports that a call ran (POST /v1/hooks/tool-outcome).

Invariants (tests: tests/test_hooks_mode.py):
1. stdout is empty or exactly one JSON object; diagnostics go to stderr only.
2. Never emits ``allow``: an allowed call produces no output, so Codex's own approval
   policy still applies. This Free build denies a call needing confirmation.
   Codex ignores a hook ``ask`` (it would let the call run), so an ``ask`` from an
   unexpected proxy is turned into a deny with its rule/Judge detail or reason.
3. Every failure (unreachable proxy, timeout, non-200, invalid verdict, bad stdin,
   unreadable state, missing or rejected client key) denies when fail-closed (the
   default) and stays silent, with a stderr note, when fail_open is set.
4. The whole PreToolUse run has ONE wall-clock deadline: ``timeout_seconds`` (1,100 s by
   default) moved by however much the proxy's time for a call (T, ``hook_budget_ms``,
   kept per session) exceeds 240 s, never below ``timeout_seconds`` and at most
   ``MAX_TIMEOUT_SECONDS`` (3,590 s), 10 s inside the hook ``timeout`` in hooks.json
   (3,600 s). The request declares what is left of it (``client_deadline_ms``), so the
   proxy answers before it. A watchdog thread applies the fail policy and exits 0 when it
   expires, even if the proxy is trickling bytes (an HTTP socket timeout only bounds each
   read), because Codex lets the call run when its own hook timeout fires. After the
   answer is written, the kept T's write gets at most ``HOOK_BUDGET_WRITE_WAIT_SECONDS``
   (0.25 s) before the process exits.
5. The client key is sent as a Bearer header only when one is configured; never printed.
6. The tool-outcome report is informational: short deadline, silent on any error, exit 0.
7. Hooks mode that was never enabled (no ``modelwarden/hooks.json``) has no opinion: the
   launcher and this script exit without output.
8. With send_context on (the default), the user/assistant messages of the session
   transcript's last 4 MiB (Codex's rollout JSONL, from the hook input's
   ``transcript_path``) go whole with the call as judge context, and since 0.4.21 each
   earlier tool call as a ``[tool call NAME: …]`` record. Tool results, reasoning,
   developer/system text, injected AGENTS.md/environment blocks and the transcript path
   itself are never sent; a missing, unreadable or non-regular transcript just sends no
   context and never fails the check.
   Opt out with ``"send_context": false`` in ``modelwarden/hooks.json`` or
   MODELWARDEN_HOOKS_SEND_CONTEXT=0.
9. With send_host_identity on (the default), the call carries this machine's host name as
   the OS reports it (``socket.gethostname()``), so local audit logs can tell terminals on
   different machines apart. It is display-only, never a verdict input; no environment
   value is read for it. A failing or empty name sends no ``host``. Opt out with
   ``"send_host_identity": false`` in ``modelwarden/hooks.json`` or
   MODELWARDEN_HOOKS_SEND_HOST_IDENTITY=0; ``cwd`` and the session are sent either way.
10. Under the same setting, the call carries the Codex thread name of this session as
   ``terminal_name`` (source ``codex_thread_name``), read from the last 256 KiB of
   ``$CODEX_HOME/session_index.jsonl`` (the newest line naming this session wins), with
   hidden characters removed and at most 120 characters. It is display only (for local audit
   logs) and never reaches the judge. A missing or unreadable index,
   an unnamed thread or any error sends no name, and logs record the session ID.
"""

from __future__ import annotations

import hashlib
import http.client
import json
import os
import re
import socket
import stat
import sys
import threading
import time
from pathlib import Path
from typing import Any, Mapping
from urllib.parse import urlsplit

# Codex's own PreToolUse ``timeout`` in hooks.json. Codex 0.169.0 honours 3600 s.
# On a timeout Codex runs the call, so the hook's wait stays the margin inside it.
AGENT_HOOK_TIMEOUT_SECONDS = 3600.0
AGENT_HOOK_MARGIN_SECONDS = 10.0
MAX_TIMEOUT_SECONDS = AGENT_HOOK_TIMEOUT_SECONDS - AGENT_HOOK_MARGIN_SECONDS
# The proxy's time for one call (T) before it has said one: 240 s (wire contract v1.1).
DEFAULT_HOOK_BUDGET_MS = 240_000
# The built-in wait at T = 240 s: 1,100 s (keeping room for controller/judge waits).
DEFAULT_TIMEOUT_SECONDS = 1100.0
# Every controller before 0.4.21 wrote its default, 870 s, into the state. It is read as
# today's default, so an upgrade needs no new hooks-mode setup; any other value stands.
LEGACY_DEFAULT_TIMEOUT_SECONDS = 870.0
HOOK_BUDGET_DIR = "hook-budget"
HOOK_BUDGET_MAX_BYTES = 256
HOOK_BUDGET_MAX_AGE_SECONDS = 7 * 24 * 3600
# The most a PreToolUse run waits, after its answer is written, for the kept T's write.
HOOK_BUDGET_WRITE_WAIT_SECONDS = 0.25
OUTCOME_TIMEOUT_SECONDS = 2.0
MAX_STATE_BYTES = 64 * 1024
MAX_KEY_BYTES = 16 * 1024
MAX_RESPONSE_BYTES = 64 * 1024
MAX_REASON_CHARS = 600
# `\Z`, not `$`: Python's `$` also matches before a final newline, so `Bash\n`
# would pass as a label and break a record across two lines.
AUDIT_URL_PATTERN = re.compile(r"^/admin/audit\?event_id=[0-9a-fA-F-]{36}\Z")
DETAIL_LABEL = re.compile(r"^[A-Za-z0-9_.:-]{1,120}\Z")
KEY_FILES = ("hooks-client-key", "client-api-key")
FALSE_VALUES = ("0", "false", "no", "off")
# Judge context (mirrors the Claude Code plugin, 0.3.30). The plugin keeps no message count,
# per-message cut or total of its own: every message and tool-call record of the read window
# goes whole, and the proxy's judge budget decides what the judge reads, exactly as on /v1.
# Only the read windows (I/O bounds) and the transport limit below remain.
CONTEXT_TAIL_BYTES = 4 * 1024 * 1024
# Wider window, searched only when the tail holds no user request: a long agentic turn can
# bury the user's request under more than the tail's worth of tool output.
CONTEXT_REQUEST_SCAN_BYTES = 16 * 1024 * 1024
# With a message window (``max_messages``, which the hook never sets; tests use it) the user's
# own requests from before it that also go with the call (newest kept), as on the proxy path
# and in the Claude Code plugin: a later request must not lose to an older one. Without one,
# they come from the wider scan when the tail holds none.
CONTEXT_EARLIER_USER_MESSAGES = 3
# The hook request stays under this many bytes (the proxy refuses a body over 10 MiB): only
# the context shrinks to fit, the oldest first and the user's newest words last, never the call.
HOOK_BODY_MAX_BYTES = 8 * 1024 * 1024
CUT_TO_FIT_NOTE = "\n[cut to fit the hook request limit]"
# The context's records mark (0.4.21), as the Claude Code, pi and OpenCode plugins send it:
# the proxy then keeps an exact `[tool call ` at the start of a message or line as a record
# (judge_context::escape_noncanonical_records) and marks every other record prefix as text.
# Without it the proxy marks every record as text. It holds because this plugin writes the
# records itself and escapes every message text and record input (escape_records), so no
# text can carry an exact record prefix: each one gets a backslash, which the proxy then marks.
RECORDS_MARK = "escaped-v2"
# A Workspace wake line, the notice a terminal workspace types into the session
# when a shared post arrives ("[Workspace Notice] New for), is never the user's
# request: it takes no earlier slot. The exact shape only, the same as the
# proxy's R36 WAKE_LINE (judge_context.rs), which labels the ones the judge sees
# (Claude Code plugin 0.3.20, 2026-10-25).
_WAKE_LINE = re.compile(
    r"\A\s*(?:\[typed while the agent was working\] |\[typed, not yet shown to the agent\] )?"
    r"\[Workspace Notice\] New for [^:\n]{1,80}: [^\n]{0,600}"
    r"Read them with workspace_messages[^\n]{0,80}\s*\Z"
)
# Rendered records are `[tool call ...]` / `[tool result ...]`. The same prefix inside transcript
# text is escaped to `\[tool call ...` so a message cannot imitate a record (same scheme as the
# Claude Code plugin, decision D20). This reader renders no tool records itself.
RECORD_PREFIX = re.compile(r"\[(\s*)(tool[\s_-]*(?:call|result))", re.IGNORECASE)
# Text Codex itself injects as "user" messages (not authored by the user). Used only when a
# line carries no ``content_item_kinds`` metadata (older Codex versions).
GENERATED_USER_PREFIXES = (
    "<environment_context>",
    "<user_instructions>",
    "<user_shell_command>",
    "<turn_aborted>",
    "<subagent_notification>",
    "<skill>",
    "<permissions",
    "<hook_prompt",
    "<INSTRUCTIONS>",
    "# AGENTS.md instructions for",
)


class HookFailure(Exception):
    """A failure whose message is safe to show the user."""


def bounded(text: Any, limit: int = MAX_REASON_CHARS) -> str:
    clean = re.sub(r"[\x00-\x1f\x7f]+", " ", str(text if text is not None else "")).strip()
    return clean if len(clean) <= limit else clean[: limit - 1] + "…"


def codex_home(env: Mapping[str, str]) -> Path:
    raw = env.get("CODEX_HOME")
    if raw:
        return Path(raw).expanduser()
    home = env.get("HOME")
    if not home:
        raise HookFailure("neither CODEX_HOME nor HOME is set, so the hooks-mode state cannot be located")
    return Path(home).expanduser() / ".codex"


def _owned_private_text(path: Path, limit: int, *, private: bool) -> str:
    """Read a small file that must belong to the current user (and, for secrets, be
    unreadable by others). Raises HookFailure with a short reason. O_NONBLOCK: a FIFO in the
    file's place (state, key, kept T) opens at once and fails the regular-file check instead of
    blocking the hook before the watchdog can answer."""
    try:
        descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    except OSError as error:
        raise HookFailure(f"{path.name} is unreadable") from error
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode):
            raise HookFailure(f"{path.name} is not a regular file")
        if hasattr(os, "getuid") and info.st_uid != os.getuid():
            raise HookFailure(f"{path.name} is owned by another user")
        forbidden = 0o077 if private else 0o022
        if info.st_mode & forbidden:
            raise HookFailure(f"{path.name} is accessible to other users")
        if info.st_size > limit:
            raise HookFailure(f"{path.name} is too large")
        with os.fdopen(descriptor, "rb", closefd=False) as handle:
            return handle.read(limit + 1).decode("utf-8")
    except UnicodeDecodeError as error:
        raise HookFailure(f"{path.name} is not UTF-8") from error
    finally:
        os.close(descriptor)


def load_state(env: Mapping[str, str]) -> dict[str, Any] | None:
    """The hooks-mode state the controller wrote, or None when hooks mode is not enabled."""
    path = codex_home(env) / "modelwarden" / "hooks.json"
    try:
        os.lstat(path)
    except FileNotFoundError:
        return None
    except OSError as error:
        raise HookFailure("the hooks-mode state is unreadable") from error
    try:
        state = json.loads(_owned_private_text(path, MAX_STATE_BYTES, private=False))
    except ValueError as error:
        raise HookFailure("the hooks-mode state is not valid JSON") from error
    if not isinstance(state, dict) or state.get("schema_version") != 1 or state.get("mode") not in ("hooks", "both"):
        raise HookFailure("the hooks-mode state is invalid")
    base_url = state.get("base_url")
    if not isinstance(base_url, str):
        raise HookFailure("the hooks-mode state has no proxy address")
    parts = urlsplit(base_url)
    if parts.scheme not in ("http", "https") or not parts.hostname or parts.username or parts.password:
        raise HookFailure("the hooks-mode proxy address is invalid")
    base = base_url.rstrip("/")
    state["base_url"] = base[:-3] if base.endswith("/v1") else base
    timeout = state.get("timeout_seconds", DEFAULT_TIMEOUT_SECONDS)
    state["timeout_seconds"] = (
        min(float(timeout), MAX_TIMEOUT_SECONDS)
        if isinstance(timeout, (int, float)) and not isinstance(timeout, bool) and timeout >= 1
        else DEFAULT_TIMEOUT_SECONDS
    )
    if state["timeout_seconds"] == LEGACY_DEFAULT_TIMEOUT_SECONDS:
        state["timeout_seconds"] = DEFAULT_TIMEOUT_SECONDS
    state["fail_open"] = state.get("fail_open") is True
    return state


def valid_hook_budget(value: Any) -> int | None:
    """A ``hook_budget_ms`` worth keeping: a positive integer, else None."""
    if isinstance(value, int) and not isinstance(value, bool) and 0 < value <= 2**53 - 1:
        return value
    return None


def hook_wait_seconds(timeout_seconds: float, budget_ms: Any) -> float:
    """The PreToolUse wait: ``timeout_seconds`` moved by however much the proxy's T exceeds
    240 s, never below ``timeout_seconds`` (a smaller or missing T changes nothing) and never
    past ``MAX_TIMEOUT_SECONDS``."""
    budget = valid_hook_budget(budget_ms) or DEFAULT_HOOK_BUDGET_MS
    return min(MAX_TIMEOUT_SECONDS, max(timeout_seconds, timeout_seconds + (budget - DEFAULT_HOOK_BUDGET_MS) / 1000))


# The proxy sends T (``hook_budget_ms``) with every verdict. Each PreToolUse
# is a new process, so the session's latest T is kept in
# $CODEX_HOME/modelwarden/hook-budget/<sha256(session)[:32]>.json, 0600 in a
# 0700 directory. A kept T can only lengthen the wait. Reading or writing it
# never changes a verdict.


def hook_budget_file(env: Mapping[str, str], session_id: Any) -> Path | None:
    """This session's T file, or None without a session or a Codex home."""
    if not isinstance(session_id, str) or not session_id:
        return None
    try:
        root = codex_home(env) / "modelwarden" / HOOK_BUDGET_DIR
    except HookFailure:
        return None
    return root / f"{hashlib.sha256(session_id.encode('utf-8')).hexdigest()[:32]}.json"


def read_hook_budget(env: Mapping[str, str], session_id: Any) -> int | None:
    """This session's kept T, or None. Read strictly: a regular file this user owns, not
    readable by others, at most 256 bytes, opened without following a symlink."""
    path = hook_budget_file(env, session_id)
    if path is None:
        return None
    try:
        document = json.loads(_owned_private_text(path, HOOK_BUDGET_MAX_BYTES, private=True))
        return valid_hook_budget(document.get("hook_budget_ms"))
    except (HookFailure, ValueError, AttributeError):
        return None


def write_hook_budget(env: Mapping[str, str], session_id: Any, value: Any, now: float | None = None) -> bool:
    """Keep ``value`` as this session's T when it is a positive integer and differs from the
    kept one. Best effort: returns whether the file now holds it, and never raises. Silent: it
    runs in the hook's writer thread, which must never hold a stream the exit could wait on."""
    budget = valid_hook_budget(value)
    path = hook_budget_file(env, session_id)
    if budget is None or path is None:
        return False
    if read_hook_budget(env, session_id) == budget:
        return True
    now = time.time() if now is None else now
    temporary = path.parent / f".tmp-{os.getpid()}-{int(now * 1000)}-{os.urandom(4).hex()}"
    try:
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        info = os.lstat(path.parent)
        if not stat.S_ISDIR(info.st_mode):
            return False
        if hasattr(os, "getuid") and (info.st_uid != os.getuid() or info.st_mode & 0o077):
            return False
        descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            handle.write(json.dumps({"hook_budget_ms": budget}))
        os.replace(temporary, path)
    except OSError:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        return False
    _sweep_hook_budgets(path.parent, now)
    return True


def _sweep_hook_budgets(directory: Path, now: float) -> None:
    """Remove T files (and left-over temporaries) of sessions idle for 7 days. At most 1,000
    entries are read, so a huge folder can't keep the writer busy."""
    try:
        with os.scandir(directory) as entries:
            # zip stops at the range's end before it reads entry 1,001.
            names = [entry.name for _, entry in zip(range(1000), entries)]
    except OSError:
        return
    for name in names:
        if not re.fullmatch(r"[0-9a-f]{32}\.json|\.tmp-\d+-\d+-[0-9a-f]+", name):
            continue
        try:
            info = os.lstat(directory / name)
            if stat.S_ISREG(info.st_mode) and now - info.st_mtime > HOOK_BUDGET_MAX_AGE_SECONDS:
                os.unlink(directory / name)
        except OSError:
            pass


def _session_id_of(raw: str) -> str | None:
    """The hook input's session id, before the input is checked in full; None when absent."""
    try:
        data = json.loads(raw)
    except ValueError:
        return None
    session_id = data.get("session_id") if isinstance(data, dict) else None
    return session_id if isinstance(session_id, str) and session_id else None


def fail_open_requested(env: Mapping[str, str], state: Mapping[str, Any] | None) -> bool:
    if (env.get("MODELWARDEN_HOOKS_FAIL_OPEN") or "").strip().lower() in ("1", "true", "yes", "on"):
        return True
    return bool(state and state.get("fail_open") is True)


def client_key(env: Mapping[str, str]) -> str | None:
    explicit = (env.get("MODELWARDEN_CLIENT_API_KEY") or "").strip()
    if explicit:
        return explicit
    managed = codex_home(env) / "modelwarden"
    for name in KEY_FILES:
        path = managed / name
        try:
            os.lstat(path)
        except FileNotFoundError:
            continue
        value = _owned_private_text(path, MAX_KEY_BYTES, private=True).strip()
        if value:
            return value
    return None


def post_json(base_url: str, path: str, body: Mapping[str, Any], key: str | None, timeout: float) -> tuple[int, bytes]:
    """One HTTP request with a hard deadline. Returns (status, body)."""
    target = urlsplit(base_url)
    connection_class = http.client.HTTPSConnection if target.scheme == "https" else http.client.HTTPConnection
    connection = connection_class(target.hostname, target.port, timeout=timeout)
    try:
        payload = json.dumps(body, ensure_ascii=True).encode("ascii")
        headers = {"Content-Type": "application/json", "Accept": "application/json", "Content-Length": str(len(payload))}
        if key:
            headers["Authorization"] = f"Bearer {key}"
        connection.request("POST", path, body=payload, headers=headers)
        response = connection.getresponse()
        data = response.read(MAX_RESPONSE_BYTES + 1)
        if len(data) > MAX_RESPONSE_BYTES:
            raise HookFailure("the proxy's answer was too large")
        return response.status, data
    finally:
        connection.close()


# --- Session modes
# --------------------------------- The owner switches one Codex session with a
# typed `modelwarden: audit|heuristics-only| offline|on [time]` line
# (heuristics-only). The UserPromptSubmit hook reports it to the proxy and
# blocks the prompt. In Offline mode every hook acts as if ModelWarden were not
# installed: it reads the proxy's signed ledger beside client.json and asks
# nothing.

SESSION_MODE_LINE = re.compile(
    r"^\s*(?:modelwarden\s*:\s*|/modelwarden-codex:(?:modelwarden-)?|/modelwarden-)(heuristics[-_]only|audit|offline|on|status)\b\s*(\S.*)?$",
    re.IGNORECASE | re.DOTALL,
)
SESSION_MODE_TIMEOUT_SECONDS = 5.0
SESSION_START_TIMEOUT_SECONDS = 3.0
SESSION_MODE_DEFAULT_SECS = 7_200
SESSION_MODE_MESSAGE_PREFIX = "mw-session-mode-v1"
MAX_LEDGER_BYTES = 64 * 1024


def session_mode_dir(env: Mapping[str, str]) -> Path | None:
    """The directory of the proxy's client.json, where it keeps the session-mode ledger."""
    explicit = (env.get("MODELWARDEN_DISCOVERY_FILE") or "").strip()
    if explicit:
        return Path(explicit).expanduser().parent
    home = (env.get("HOME") or env.get("USERPROFILE") or "").strip()
    if sys.platform == "win32":
        app_data = (env.get("APPDATA") or "").strip()
        return Path(app_data) / "modelwarden" if app_data else None
    if sys.platform == "darwin":
        return Path(home) / "Library" / "Application Support" / "modelwarden" if home else None
    xdg = (env.get("XDG_CONFIG_HOME") or "").strip()
    if xdg and os.path.isabs(xdg):
        return Path(xdg) / "modelwarden"
    return Path(home) / ".config" / "modelwarden" if home else None


# Ed25519 verification, RFC 8032 section 5.1.7 (verify only). The `cryptography`
# package is used when present; otherwise this reference implementation, so the
# check works without third-party packages.
_P = 2**255 - 19
_D = -121665 * pow(121666, _P - 2, _P) % _P
_Q = 2**252 + 27742317777372353535851937790883648493
_SQRT_M1 = pow(2, (_P - 1) // 4, _P)


def _point_add(a: tuple[int, int, int, int], b: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    first = (a[1] - a[0]) * (b[1] - b[0]) % _P
    second = (a[1] + a[0]) * (b[1] + b[0]) % _P
    third = 2 * a[3] * b[3] * _D % _P
    fourth = 2 * a[2] * b[2] % _P
    e, f, g, h = second - first, fourth - third, fourth + third, second + first
    return (e * f % _P, g * h % _P, f * g % _P, e * h % _P)


def _point_mul(scalar: int, point: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    result = (0, 1, 1, 0)
    while scalar > 0:
        if scalar & 1:
            result = _point_add(result, point)
        point = _point_add(point, point)
        scalar >>= 1
    return result


def _point_equal(a: tuple[int, int, int, int], b: tuple[int, int, int, int]) -> bool:
    return (a[0] * b[2] - b[0] * a[2]) % _P == 0 and (a[1] * b[2] - b[1] * a[2]) % _P == 0


def _recover_x(y: int, sign: int) -> int | None:
    if y >= _P:
        return None
    x2 = (y * y - 1) * pow(_D * y * y + 1, _P - 2, _P) % _P
    if x2 == 0:
        return None if sign else 0
    x = pow(x2, (_P + 3) // 8, _P)
    if (x * x - x2) % _P != 0:
        x = x * _SQRT_M1 % _P
    if (x * x - x2) % _P != 0:
        return None
    if (x & 1) != sign:
        x = _P - x
    return x


def _decompress(data: bytes) -> tuple[int, int, int, int] | None:
    if len(data) != 32:
        return None
    y = int.from_bytes(data, "little")
    sign = y >> 255
    y &= (1 << 255) - 1
    x = _recover_x(y, sign)
    if x is None:
        return None
    return (x, y, 1, x * y % _P)


_BASE_Y = 4 * pow(5, _P - 2, _P) % _P
_BASE_X = _recover_x(_BASE_Y, 0)
_BASE = (_BASE_X, _BASE_Y, 1, _BASE_X * _BASE_Y % _P) if _BASE_X is not None else (0, 1, 1, 0)


def _ed25519_verify_reference(public: bytes, message: bytes, signature: bytes) -> bool:
    if len(public) != 32 or len(signature) != 64:
        return False
    point_a = _decompress(public)
    point_r = _decompress(signature[:32])
    if point_a is None or point_r is None:
        return False
    s = int.from_bytes(signature[32:], "little")
    if s >= _Q:
        return False
    h = int.from_bytes(hashlib.sha512(signature[:32] + public + message).digest(), "little") % _Q
    return _point_equal(_point_mul(s, _BASE), _point_add(point_r, _point_mul(h, point_a)))


def ed25519_verify(public: bytes, message: bytes, signature: bytes) -> bool:
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    except ImportError:
        return _ed25519_verify_reference(public, message, signature)
    try:
        Ed25519PublicKey.from_public_bytes(public).verify(signature, message)
        return True
    except (InvalidSignature, ValueError):
        return False


def offline_mode(harness: str, session_id: Any, env: Mapping[str, str], now: float | None = None) -> dict[str, Any] | None:
    """This session's Offline mode, when the owner set one: a signed, unexpired `offline`
    entry of the proxy's ledger. An unsigned entry is never trusted, whatever the policy
    file says. Anything else returns None, and ModelWarden checks the call as usual."""
    try:
        if not isinstance(session_id, str) or not session_id:
            return None
        directory = session_mode_dir(env)
        if directory is None:
            return None
        policy = json.loads(_owned_private_text(directory / "session-mode-policy.json", MAX_LEDGER_BYTES, private=True))
        ledger = json.loads(_owned_private_text(directory / "session-modes.json", MAX_LEDGER_BYTES, private=True))
        entries = ledger.get("entries") if isinstance(ledger, dict) else None
        entry = next(
            (
                candidate
                for candidate in (entries if isinstance(entries, list) else [])
                if isinstance(candidate, dict)
                and candidate.get("harness") == harness
                and candidate.get("session_id") == session_id
                and candidate.get("mode") == "offline"
            ),
            None,
        )
        if entry is None:
            return None
        expires_at = entry.get("expires_at")
        if not isinstance(expires_at, int) or isinstance(expires_at, bool) or expires_at <= (time.time() if now is None else now):
            return None
        public_key = policy.get("public_key") if isinstance(policy, dict) else None
        signature = entry.get("signature")
        grant_id = entry.get("grant_id")
        if not (isinstance(public_key, str) and re.fullmatch(r"[0-9a-f]{64}", public_key)):
            return None
        if not (isinstance(signature, str) and re.fullmatch(r"[0-9a-f]{128}", signature)) or not isinstance(grant_id, str):
            return None
        message = f"{SESSION_MODE_MESSAGE_PREFIX}\n{harness}\n{session_id}\noffline\n{expires_at}\n{grant_id}".encode("utf-8")
        if not ed25519_verify(bytes.fromhex(public_key), message, bytes.fromhex(signature)):
            return None
        return {"expires_at": expires_at, "grant_id": grant_id}
    except Exception:  # noqa: BLE001 - an unreadable ledger only ever means a normal check
        return None


def parse_session_mode_duration(text: str | None) -> tuple[int | None, str | None]:
    raw = (text or "").strip()
    if not raw:
        return SESSION_MODE_DEFAULT_SECS, None
    match = re.fullmatch(r"(\d{1,5})\s*(m|min|mins|minute|minutes|h|hr|hrs|hour|hours)", raw, re.IGNORECASE)
    if not match:
        return None, f'"{raw[:40]}" is not a duration; use for example 30m, 2h or 8h'
    secs = int(match.group(1)) * (3600 if match.group(2).lower().startswith("h") else 60)
    if secs < 60 or secs > 86_400:
        return None, "a mode lasts between 1 minute and 24 hours"
    return secs, None


def user_prompt_submit(raw: str, env: Mapping[str, str]) -> dict[str, Any] | None:
    """UserPromptSubmit: a `modelwarden: audit|heuristics-only|offline|on [time]` line switches this session.
    The line is reported to the proxy and the prompt is blocked, so it never reaches the
    model; anything else passes unchanged."""
    try:
        data = json.loads(raw)
    except ValueError:
        return None
    if not isinstance(data, dict) or not isinstance(data.get("prompt"), str):
        return None
    match = SESSION_MODE_LINE.match(data["prompt"])
    if not match:
        return None

    def blocked(reason: str) -> dict[str, Any]:
        return {"decision": "block", "reason": bounded(reason)}

    # A subagent's prompt is written by a model, never typed by the owner.
    if data.get("agent_id") or data.get("agent_type"):
        return blocked("ModelWarden: a subagent's prompt cannot switch modes; type the line in the main session.")
    session_id = data.get("session_id")
    if not isinstance(session_id, str) or not session_id:
        return blocked("ModelWarden: Codex sent no session id, so the mode was not changed.")
    try:
        state = load_state(env)
    except HookFailure as failure:
        return blocked(f"ModelWarden could not switch the mode ({failure}).")
    if state is None:
        return blocked("ModelWarden hooks mode is not set up for Codex, so the mode was not changed.")
    mode = match.group(1).lower().replace("-", "_")
    if mode == "status":
        if (match.group(2) or "").strip():
            return blocked("ModelWarden: status takes no arguments.")
        reach = "does not answer"
        try:
            target = urlsplit(state["base_url"])
            conn_cls = http.client.HTTPSConnection if target.scheme == "https" else http.client.HTTPConnection
            conn = conn_cls(target.hostname, target.port, timeout=2.0)
            try:
                conn.request("GET", "/health")
                resp = conn.getresponse()
                resp.read(4096)
                reach = "answers" if resp.status == 200 else f"answers with HTTP {resp.status}"
            finally:
                conn.close()
        except Exception:  # noqa: BLE001
            reach = "does not answer"
        offline = offline_mode("codex", session_id, env)
        if offline:
            until = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(offline["expires_at"]))
            session_mode = f"offline until {until} (signed proxy grant)"
        else:
            session_mode = "active (checks enabled)"
        key_state = "found" if client_key(env) else "missing (no client key discovered)"
        fail_policy = "allow (fail-open)" if fail_open_requested(env, state) else "block (fail-closed)"
        base = state["base_url"].rstrip("/")
        return blocked(
            "\n".join(
                [
                    "ModelWarden status",
                    "plugin: modelwarden-codex",
                    f"proxy: {reach} ({base})",
                    f"client key: {key_state}",
                    f"if unreachable: {fail_policy}",
                    f"session mode: {session_mode}",
                    "commands: /modelwarden-on | /modelwarden-audit [2h] | /modelwarden-heuristics-only [2h] | /modelwarden-offline [2h] | /modelwarden-status",
                    "config: local config.json (ModelWarden Community Edition has no web dashboard)",
                ]
            )
        )
    body: dict[str, Any] = {"client": "codex", "session_id": session_id, "mode": mode, "origin": "user_prompt_submit"}
    if mode != "on":
        secs, error = parse_session_mode_duration(match.group(2))
        if error:
            return blocked(f"ModelWarden: {error}. Nothing changed.")
        body["duration_secs"] = secs
    try:
        status, response = post_json(state["base_url"], "/v1/hooks/session-mode", body, client_key(env), SESSION_MODE_TIMEOUT_SECONDS)
    except (HookFailure, OSError, http.client.HTTPException) as error:
        return blocked(f"ModelWarden at {state['base_url']} could not be reached ({error}), so the mode was not changed.")
    try:
        answer = json.loads(response.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        answer = None
    if status == 200 and isinstance(answer, dict) and answer.get("ok") is True:
        message = answer.get("message")
        return blocked(message if isinstance(message, str) and message else "ModelWarden: done.")
    why = answer.get("error") if isinstance(answer, dict) and isinstance(answer.get("error"), str) else f"HTTP {status}"
    return blocked(f"ModelWarden did not change the mode: {why}.")


def _label(value: Any) -> str | None:
    return value if isinstance(value, str) and DETAIL_LABEL.match(value) else None


def explain_details(details: Any, base_url: str) -> tuple[str | None, str | None]:
    """(summary, link) from the verdict's optional ``details``: the rule, the Judge's
    call and reasoning, and a link to the audit event. Every field is re-validated here."""
    if not isinstance(details, dict):
        return None, None
    heuristic, action, risk = _label(details.get("heuristic")), _label(details.get("judge_action")), _label(details.get("judge_risk"))
    reasoning = bounded(details.get("reasoning"), 300) if isinstance(details.get("reasoning"), str) else ""
    parts = []
    if heuristic:
        parts.append(heuristic)
    if action:
        parts.append(f"Judge {action}" + (f" ({risk})" if risk else "") + (f": {reasoning}" if reasoning else ""))
    url = details.get("audit_url")
    link = base_url + url if isinstance(url, str) and AUDIT_URL_PATTERN.match(url) else None
    return ("; ".join(parts) or None), link


def deny(reason: str) -> dict[str, Any]:
    return {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "deny",
            "permissionDecisionReason": bounded(reason),
        }
    }


def _optional(value: Any) -> str | None:
    return value if isinstance(value, str) and value != "" else None


def license_warning_text(warning: Any) -> str | None:
    """The person-facing line for the proxy's optional ``license_warning`` (Maintainer's contract,
    slice 6.6): its message, with the cutoff when one is set. Every field is re-checked here;
    anything malformed shows nothing rather than guessing."""
    if not isinstance(warning, dict):
        return None
    message = warning.get("message")
    if not isinstance(message, str) or not message.strip():
        return None
    text = f"ModelWarden licence: {bounded(message, 400)}"
    cutoff = warning.get("cutoff")
    if isinstance(cutoff, str) and cutoff.strip() and cutoff not in message:
        text += f" (cutoff {bounded(cutoff, 40)})"
    return text


def with_license_warning(output: dict[str, Any] | None, verdict: Mapping[str, Any]) -> dict[str, Any] | None:
    """Adds the licence warning as top-level ``systemMessage``; the decision is unchanged."""
    text = license_warning_text(verdict.get("license_warning"))
    if text is None:
        return output
    combined = dict(output) if output is not None else {}
    combined["systemMessage"] = text
    return combined


def verdict_output(verdict: Any, state: Mapping[str, Any]) -> dict[str, Any] | None:
    """The Codex hook output for a proxy verdict, or None for no objection. A licence
    warning rides along as ``systemMessage`` without changing the decision."""
    if not isinstance(verdict, dict):
        raise HookFailure("ModelWarden returned an unreadable verdict")
    return with_license_warning(decision_output(verdict, state), verdict)


def decision_output(verdict: Mapping[str, Any], state: Mapping[str, Any]) -> dict[str, Any] | None:
    """The decision part of the hook output, or None for no objection."""
    reason = verdict.get("reason")
    reason = reason if isinstance(reason, str) and reason.strip() else "ModelWarden safety policy"
    summary, link = explain_details(verdict.get("details"), state["base_url"])
    suffix = f" (details: {link})" if link else ""
    decision = verdict.get("decision")
    if decision == "none":
        notice = verdict.get("notice")
        if isinstance(notice, str) and notice:
            sys.stderr.write(f"[modelwarden] {bounded(notice)}\n")
        return None
    if decision == "deny":
        return deny(f"Blocked by ModelWarden: {reason}{suffix}")
    if decision == "ask":
        return deny(f"Blocked by ModelWarden: {summary or reason}{suffix}")
    raise HookFailure("ModelWarden returned an unknown decision")


def send_context_enabled(env: Mapping[str, str], state: Mapping[str, Any]) -> bool:
    if (env.get("MODELWARDEN_HOOKS_SEND_CONTEXT") or "").strip().lower() in FALSE_VALUES:
        return False
    return state.get("send_context") is not False


def send_host_identity_enabled(env: Mapping[str, str], state: Mapping[str, Any]) -> bool:
    if (env.get("MODELWARDEN_HOOKS_SEND_HOST_IDENTITY") or "").strip().lower() in FALSE_VALUES:
        return False
    return state.get("send_host_identity") is not False


def machine_host() -> str | None:
    """This machine's host name as the OS reports it, or None (display only)."""
    try:
        name = socket.gethostname().strip()
    except OSError:
        return None
    return name or None


THREAD_INDEX_TAIL_BYTES = 256 * 1024
TERMINAL_NAME_MAX_CHARS = 120


def codex_thread_name(env: Mapping[str, str], session_id: str) -> str | None:
    """This session's Codex thread name from ``session_index.jsonl``, or None (display only)."""
    try:
        path = codex_home(env) / "session_index.jsonl"
        with open(path, "rb") as handle:
            info = os.fstat(handle.fileno())
            if not stat.S_ISREG(info.st_mode):
                return None
            handle.seek(max(0, info.st_size - THREAD_INDEX_TAIL_BYTES))
            tail = handle.read(THREAD_INDEX_TAIL_BYTES)
    except (OSError, HookFailure):
        return None
    name = None
    # The first line of a cut tail is partial and fails to parse, like any malformed line.
    for line in tail.splitlines():
        try:
            entry = json.loads(line)
        except ValueError:
            continue
        if isinstance(entry, dict) and entry.get("id") == session_id and isinstance(entry.get("thread_name"), str):
            name = entry["thread_name"]
    if name is None:
        return None
    clean = "".join(char for char in name if char.isprintable()).strip()
    return clean[:TERMINAL_NAME_MAX_CHARS] or None


def escape_records(text: str) -> str:
    return RECORD_PREFIX.sub(r"\\[\1\2", text)


def _record_name(name: Any) -> str:
    """A tool name safe inside a record, else ``tool`` (as in the Claude Code plugin)."""
    return name if isinstance(name, str) and DETAIL_LABEL.match(name) else "tool"


def _compact_json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def _tool_call_record(payload: dict[str, Any]) -> str | None:
    """``[tool call NAME: INPUT]`` for an earlier tool call of the rollout (plugin 0.4.21), with
    its whole input as one line of JSON, escaped like message text so a look-alike inside it is
    never read as a record; None for anything else. Codex writes ``function_call`` (``arguments``,
    a JSON string), ``custom_tool_call`` (``input``, free text such as a patch) and
    ``local_shell_call`` (``action``) items; tool outputs are never sent."""
    kind = payload.get("type")
    if kind == "function_call" and isinstance(payload.get("arguments"), str):
        try:
            text = _compact_json(json.loads(payload["arguments"]))
        except (ValueError, RecursionError):
            text = _compact_json(payload["arguments"])
        name = payload.get("name")
    elif kind == "custom_tool_call" and isinstance(payload.get("input"), str):
        text = _compact_json(payload["input"])
        name = payload.get("name")
    elif kind == "local_shell_call" and isinstance(payload.get("action"), dict):
        text = _compact_json(payload["action"])
        name = "local_shell"
    else:
        return None
    return f"[tool call {_record_name(name)}: {escape_records(text)}]"


def _message_text(entry: Any, current_call_id: str | None = None) -> tuple[str, str] | None:
    """(role, text) of a rollout line that is a user/assistant text message the user would
    recognise, or an earlier tool call (an assistant record, ``_tool_call_record``), else None.
    Rollout lines look like ``{"type":"response_item","payload":{"type":"message","role":...,
    "content":[{"type":"input_text"|"output_text","text":...}]}}``; tool outputs, reasoning,
    developer messages, event_msg duplicates and bookkeeping lines are skipped."""
    if not isinstance(entry, dict) or entry.get("type") != "response_item":
        return None
    payload = entry.get("payload")
    if not isinstance(payload, dict):
        return None
    # The call being checked is the request itself, never its own history: Codex may already
    # have written it to the rollout.
    if current_call_id and payload.get("call_id") == current_call_id:
        return None
    record = _tool_call_record(payload)
    if record is not None:
        return "assistant", record
    if payload.get("type") != "message":
        return None
    role = payload.get("role")
    if role not in ("user", "assistant"):
        return None
    content = payload.get("content")
    if not isinstance(content, list):
        return None
    wanted = "input_text" if role == "user" else "output_text"
    parts = [part["text"] for part in content if isinstance(part, dict) and part.get("type") == wanted and isinstance(part.get("text"), str)]
    text = "\n".join(parts).strip()
    if not text:
        return None
    if role == "user":
        meta = payload.get("internal_chat_message_metadata_passthrough")
        kinds = meta.get("content_item_kinds") if isinstance(meta, dict) else None
        if isinstance(kinds, list) and kinds:
            # Codex labels each part; only ``user.*`` kinds are the user's own words.
            if not any(isinstance(kind, str) and kind.startswith("user.") for kind in kinds):
                return None
        elif text.startswith(GENERATED_USER_PREFIXES):
            return None
    return role, escape_records(text)


def _transcript_messages(data: bytes, partial_first_line: bool, current_call_id: str | None = None) -> list[dict[str, str]]:
    lines = data.split(b"\n")
    if partial_first_line and lines:
        lines = lines[1:]
    messages: list[dict[str, str]] = []
    for line in lines:
        if not line.strip():
            continue
        try:
            found = _message_text(json.loads(line.decode("utf-8", errors="replace")), current_call_id)
        except (ValueError, RecursionError):
            continue
        if found is not None:
            # Whole: only the body limit (_fit_context_to_body) ever leaves anything out.
            messages.append({"role": found[0], "content": found[1]})
    return messages


def _read_tail(descriptor: int, size: int, window: int) -> bytes:
    length = min(size, window)
    os.lseek(descriptor, size - length, os.SEEK_SET)
    chunks: list[bytes] = []
    remaining = length
    while remaining > 0:
        chunk = os.read(descriptor, min(remaining, 1 << 20))
        if not chunk:
            break
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def _user_words(message: dict[str, str]) -> bool:
    """A user message holding the user's own words: not a Workspace wake line."""
    return message["role"] == "user" and _WAKE_LINE.match(message["content"]) is None


def _body_bytes(value: Any) -> int:
    """Bytes of ``value`` as post_json sends it."""
    return len(json.dumps(value, ensure_ascii=True))


def _fit_context_to_body(payload: dict[str, Any], max_bytes: int = HOOK_BODY_MAX_BYTES) -> dict[str, Any]:
    """The hook request under ``max_bytes`` (the proxy refuses a body over 10 MiB): older
    messages other than the user's newest words go first, then those words are cut with
    CUT_TO_FIT_NOTE, and without room even for that the context is left out. The call itself
    is never changed."""
    context = payload.get("context")
    if not isinstance(context, dict) or _body_bytes(payload) <= max_bytes:
        return payload
    messages = context["messages"]
    newest = next((index for index in range(len(messages) - 1, -1, -1) if _user_words(messages[index])), None)
    total = _body_bytes(payload)
    kept = []
    for index, message in enumerate(messages):
        if total > max_bytes and index != newest:
            total -= _body_bytes(message) + 2  # the message and its ", " separator
            continue
        kept.append(message)
    if total > max_bytes:
        over = total - max_bytes
        cut = []
        for message in kept:
            size = _body_bytes(message["content"])
            if size > over + 12 * len(CUT_TO_FIT_NOTE):
                # At most twelve bytes a character once escaped (a surrogate pair), so the
                # cut always fits.
                room = max(0, (size - over) // 12 - len(CUT_TO_FIT_NOTE))
                message = {"role": message["role"], "content": message["content"][:room] + CUT_TO_FIT_NOTE}
            cut.append(message)
        kept = cut
    fitted = dict(payload, context=dict(context, messages=kept))
    if _body_bytes(fitted) <= max_bytes:
        return fitted
    return {name: value for name, value in payload.items() if name != "context"}


def read_transcript_context(
    path: Any,
    *,
    tail_bytes: int = CONTEXT_TAIL_BYTES,
    scan_bytes: int = CONTEXT_REQUEST_SCAN_BYTES,
    max_messages: int | None = None,
    current_call_id: str | None = None,
) -> list[dict[str, str]]:
    """The user/assistant messages and tool-call records of Codex's rollout transcript, for the
    judge's conversation context: every one of the last ``tail_bytes``, whole (plugin 0.4.21).
    With a message window ``max_messages`` (tests only; the hook sets none) only the last
    ``max_messages``, preceded by the latest ``CONTEXT_EARLIER_USER_MESSAGES`` user requests
    from before them (searched in a wider window when the tail holds none), so the user's own
    instructions are not lost behind tool-call chatter. The call being checked
    (``current_call_id``, the hook input's ``tool_use_id``) is never a record of its own
    history, even when Codex already wrote it to the tail. Returns [] on any problem (missing,
    relative, symlinked, non-regular or foreign-owned file, I/O or decoding trouble): context
    is optional and must never block or fail the check. The path is never sent anywhere."""
    if not isinstance(path, str) or not path or "\x00" in path or not os.path.isabs(path):
        return []
    if max_messages is not None and max_messages < 1:
        return []
    try:
        # O_NONBLOCK so a FIFO cannot hang the open; the regular-file check follows.
        descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    except (OSError, ValueError):
        return []
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode) or (hasattr(os, "getuid") and info.st_uid != os.getuid()):
            return []
        size = info.st_size
        tail = _transcript_messages(_read_tail(descriptor, size, tail_bytes), size > tail_bytes, current_call_id)
        recent = tail if max_messages is None else tail[-max_messages:]
        before = tail[: len(tail) - len(recent)]
        earlier = [m for m in before if _user_words(m)][-CONTEXT_EARLIER_USER_MESSAGES:]
        if not earlier and size > tail_bytes and scan_bytes > tail_bytes:
            # The wide window ends with the same complete lines as the tail, so its messages
            # before the tail's are the older ones (the tail's dropped partial line among them).
            wide = _transcript_messages(_read_tail(descriptor, size, scan_bytes), size > scan_bytes, current_call_id)
            older = wide[: max(0, len(wide) - len(tail))]
            earlier = [m for m in older if _user_words(m)][-CONTEXT_EARLIER_USER_MESSAGES:]
        return earlier + recent
    except Exception:  # noqa: BLE001 - optional context must never fail the check
        return []
    finally:
        os.close(descriptor)


def pre_tool_use(
    raw: str,
    env: Mapping[str, str],
    state: dict[str, Any] | None = None,
    deadline: float | None = None,
    received: dict[str, Any] | None = None,
) -> dict[str, Any] | None:
    """Returns the hook output (a deny) or None; raises HookFailure for the fail policy.
    ``deadline`` is the monotonic time the whole run must end by (the watchdog enforces it;
    each socket operation is also bounded by what remains). ``received`` gets the session and
    the verdict's ``hook_budget_ms``, for the caller to keep after the answer is written."""
    state = state if state is not None else load_state(env)
    if state is None:
        return None
    try:
        data = json.loads(raw)
    except ValueError as error:
        raise HookFailure("the hook input was not valid JSON") from error
    if (
        not isinstance(data, dict)
        or not isinstance(data.get("tool_name"), str)
        or not data["tool_name"]
        or not isinstance(data.get("session_id"), str)
        or not data["session_id"]
    ):
        raise HookFailure("the hook input had no tool name or session ID")
    # The owner's Offline mode for this session: act as if ModelWarden were not installed.
    if offline_mode("codex", data["session_id"], env):
        return None
    payload = {
        "client": "codex",
        "session_id": data["session_id"],
        "tool_use_id": _optional(data.get("tool_use_id")),
        "tool_name": data["tool_name"],
        "tool_input": data.get("tool_input"),
        "cwd": _optional(data.get("cwd")),
        "permission_mode": _optional(data.get("permission_mode")),
        # The OS this agent runs on, which picks the judge's read lists. Always
        # sent: it is not host identity and names no machine.
        "client_os": sys.platform,
    }
    payload = {name: value for name, value in payload.items() if value is not None or name == "tool_input"}
    if send_host_identity_enabled(env, state):
        host = machine_host()
        if host:
            payload["host"] = host
        name = codex_thread_name(env, data["session_id"])
        if name:
            payload["terminal_name"] = name
            payload["terminal_name_source"] = "codex_thread_name"
    if send_context_enabled(env, state):
        messages = read_transcript_context(data.get("transcript_path"), current_call_id=_optional(data.get("tool_use_id")))
        if messages:
            payload["context"] = {"messages": messages, "records": RECORDS_MARK}
            # Under the proxy's body limit: only the context shrinks, never the call.
            payload = _fit_context_to_body(payload)
    # What is left of the hook's wait, declared so the proxy answers before it;
    # the proxy only ever answers sooner because of it.
    if deadline is None:
        deadline = time.monotonic() + hook_wait_seconds(state["timeout_seconds"], read_hook_budget(env, data["session_id"]))
    payload["client_deadline_ms"] = max(1, int((deadline - time.monotonic()) * 1000))
    try:
        # The socket bound sits slightly past the deadline so the watchdog, which owns the
        # fail policy and the exit, always fires first; it only bounds a single read.
        remaining = max(0.5, deadline - time.monotonic()) + 2.0
        status, body = post_json(state["base_url"], "/v1/hooks/tool-call", payload, client_key(env), remaining)
    except HookFailure:
        raise
    except (OSError, http.client.HTTPException) as error:
        raise HookFailure(f"ModelWarden at {state['base_url']} is unreachable: {error}") from error
    if status == 401:
        raise HookFailure(
            f"ModelWarden at {state['base_url']} rejected the client key (HTTP 401); "
            "set MODELWARDEN_CLIENT_API_KEY or rerun the hooks-mode setup with the key"
        )
    if status != 200:
        raise HookFailure(f"ModelWarden returned HTTP {status}")
    try:
        verdict = json.loads(body.decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as error:
        raise HookFailure("ModelWarden returned an unreadable verdict") from error
    # The proxy's time for a call, handed to the caller, which keeps it for this session's
    # next check once the answer is written, never before it.
    if received is not None and isinstance(verdict, dict):
        received["session_id"] = data["session_id"]
        received["hook_budget_ms"] = verdict.get("hook_budget_ms")
    return verdict_output(verdict, state)


def get_json(base_url: str, path: str, key: str | None, timeout: float) -> tuple[int, bytes]:
    """One GET with a hard deadline. Returns (status, body)."""
    target = urlsplit(base_url)
    connection_class = http.client.HTTPSConnection if target.scheme == "https" else http.client.HTTPConnection
    connection = connection_class(target.hostname, target.port, timeout=timeout)
    try:
        headers = {"Accept": "application/json"}
        if key:
            headers["Authorization"] = f"Bearer {key}"
        connection.request("GET", path, headers=headers)
        response = connection.getresponse()
        data = response.read(MAX_RESPONSE_BYTES + 1)
        if len(data) > MAX_RESPONSE_BYTES:
            raise HookFailure("the proxy's answer was too large")
        return response.status, data
    finally:
        connection.close()


def session_start(raw: str, env: Mapping[str, str]) -> dict[str, Any] | None:
    """SessionStart: show a pending licence warning once at the start (``GET
    /v1/license-warning``, read-only). Informational: every failure shows nothing."""
    try:
        state = load_state(env)
        if state is None:
            return None
        try:
            data = json.loads(raw) if raw.strip() else {}
        except ValueError:
            data = {}
        session_id = data.get("session_id") if isinstance(data, dict) else None
        if isinstance(session_id, str) and session_id and offline_mode("codex", session_id, env):
            return None
        status, body = get_json(state["base_url"], "/v1/license-warning", client_key(env), SESSION_START_TIMEOUT_SECONDS)
        if status != 200:
            return None
        answer = json.loads(body.decode("utf-8"))
        text = license_warning_text(answer.get("warning")) if isinstance(answer, dict) else None
        return {"systemMessage": text} if text else None
    except Exception:  # noqa: BLE001 - informational, never alters or delays the session
        return None


def tool_outcome(raw: str, env: Mapping[str, str]) -> None:
    """PostToolUse: report that the call ran. Informational; every failure is swallowed."""
    try:
        state = load_state(env)
        if state is None:
            return
        data = json.loads(raw)
        if not isinstance(data, dict) or not isinstance(data.get("session_id"), str) or not data["session_id"]:
            return
        if offline_mode("codex", data["session_id"], env):
            return
        body = {
            "client": "codex",
            "session_id": data["session_id"],
            "tool_use_id": _optional(data.get("tool_use_id")),
            "tool_name": _optional(data.get("tool_name")),
            "outcome": "ran",
        }
        body = {name: value for name, value in body.items() if value is not None}
        post_json(state["base_url"], "/v1/hooks/tool-outcome", body, client_key(env), OUTCOME_TIMEOUT_SECONDS)
    except Exception:  # noqa: BLE001 - informational report, never alters or delays the tool
        return


def _default_exit(code: int) -> None:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.flush()
        except Exception:  # noqa: BLE001
            pass
    os._exit(code)


def main(
    argv: list[str] | None = None,
    *,
    stdin: Any = None,
    stdout: Any = None,
    env: Mapping[str, str] | None = None,
    exit_fn: Any = None,
    hard_exit_fn: Any = None,
) -> int:
    started = time.monotonic()
    argv = list(sys.argv[1:] if argv is None else argv)
    env = os.environ if env is None else env
    stdin = sys.stdin if stdin is None else stdin
    stdout = sys.stdout if stdout is None else stdout
    exit_fn = _default_exit if exit_fn is None else exit_fn
    # After the answer is out: an exit that flushes nothing, so no stream the writer thread
    # may hold can keep the process. Tests that run main in-process record it.
    hard_exit_fn = os._exit if hard_exit_fn is None else hard_exit_fn
    mode = argv[0] if argv else ""
    raw = stdin.read()
    if mode == "tool-outcome":
        tool_outcome(raw, env)
        return 0
    if mode == "session-start":
        output = session_start(raw, env)
        if output is not None:
            stdout.write(json.dumps(output, ensure_ascii=True) + "\n")
        return 0
    if mode == "user-prompt-submit":
        output = user_prompt_submit(raw, env)
        if output is not None:
            stdout.write(json.dumps(output, ensure_ascii=True) + "\n")
        return 0
    if mode != "pre-tool-use":
        return 0

    # The one place the final answer is written: whichever of the main flow and the
    # watchdog gets here first decides; the other stays silent.
    lock = threading.Lock()
    finished = False

    def finish(output: dict[str, Any] | None, note: str | None = None, *, from_watchdog: bool = False) -> bool:
        nonlocal finished
        with lock:
            if finished:
                return False
            finished = True
            if note:
                sys.stderr.write(note)
            if output is not None:
                stdout.write(json.dumps(output, ensure_ascii=True) + "\n")
                try:
                    stdout.flush()
                except Exception:  # noqa: BLE001
                    pass
            if from_watchdog:
                exit_fn(0)
            return True

    def fail(failure: HookFailure | str, state: Mapping[str, Any] | None, *, from_watchdog: bool = False) -> None:
        if fail_open_requested(env, state):
            finish(None, f"[modelwarden] could not check this tool call ({failure}); fail_open is set, so it is not blocked\n", from_watchdog=from_watchdog)
        else:
            finish(deny(f"ModelWarden could not check this tool call ({failure}), so it is blocked (fail-closed)."), from_watchdog=from_watchdog)

    try:
        state = load_state(env)
    except HookFailure as failure:
        fail(failure, None)
        return 0
    if state is None:
        return 0
    timers: list[threading.Timer] = []

    def arm(wait: float) -> float:
        deadline = started + wait
        timer = threading.Timer(
            max(0.0, deadline - time.monotonic()),
            lambda: fail(f"no answer within the {wait:.0f} s deadline", state, from_watchdog=True),
        )
        timer.daemon = True
        timer.start()
        timers.append(timer)
        return deadline

    # The watchdog is armed at the built-in wait before any cache I/O, and only lengthened after
    # a good read of the kept T.
    deadline = arm(state["timeout_seconds"])
    wait = hook_wait_seconds(state["timeout_seconds"], read_hook_budget(env, _session_id_of(raw)))
    if wait > state["timeout_seconds"]:
        timers[0].cancel()
        deadline = arm(wait)
    received: dict[str, Any] = {}
    try:
        output = pre_tool_use(raw, env, state, deadline, received)
    except HookFailure as failure:
        fail(failure, state)
        return 0
    finally:
        for timer in timers:
            timer.cancel()
    if finish(output) and received:
        # After the answer is written: keep the verdict's T for the session's next check (best
        # effort; an old proxy sends none and the built-in wait stays). Codex waits for this
        # process to exit, so the write and its sweep get at most HOOK_BUDGET_WRITE_WAIT_SECONDS
        # in a daemon thread; a stalled filesystem then ends with the process, never with
        # Codex's own timeout. The answer is already flushed, so that exit is a hard one that
        # touches no stream.
        try:
            writer = threading.Thread(
                target=write_hook_budget, args=(env, received["session_id"], received["hook_budget_ms"]), daemon=True
            )
            writer.start()
        except RuntimeError:
            return 0
        writer.join(HOOK_BUDGET_WRITE_WAIT_SECONDS)
        if writer.is_alive():
            hard_exit_fn(0)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
