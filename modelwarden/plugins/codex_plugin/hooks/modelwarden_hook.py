#!/usr/bin/env python3
"""ModelWarden Codex plugin: PreToolUse and PostToolUse hooks (hooks mode).

CANARY: Canonical source is crates/dashboard/assets/codex-plugin/.

Usage: modelwarden_hook.py pre-tool-use | tool-outcome   (hook JSON on stdin)

``pre-tool-use`` sends the tool call Codex is about to run to the local ModelWarden
proxy (POST /v1/hooks/tool-call, client "codex") and returns the verdict as Codex's
native PreToolUse permission result. Codex's own model traffic is never touched.
``tool-outcome`` (PostToolUse) reports that a call ran (POST /v1/hooks/tool-outcome).

Invariants (tests: tests/test_hooks_mode.py):
1. stdout is empty or exactly one JSON object; diagnostics go to stderr only.
2. Never emits ``allow``: an allowed call produces no output, so Codex's own approval
   policy still applies. A ModelWarden ask is decided on the proxy side (the proxy waits
   for the dashboard Approvals page); this hook only ever sees ``none`` or ``deny``.
   Codex ignores a hook ``ask`` (it would let the call run), so an ``ask`` from an
   unexpected proxy is turned into a deny.
3. Every failure (unreachable proxy, timeout, non-200, invalid verdict, bad stdin,
   unreadable state, missing or rejected client key) denies when fail-closed (the
   default) and stays silent, with a stderr note, when fail_open is set.
4. The whole PreToolUse run has ONE wall-clock deadline: ``timeout_seconds`` (1,100 s by
   default) moved by however much the proxy's time for a call (T, ``hook_budget_ms``,
   kept per session) exceeds 240 s, never below ``timeout_seconds`` and at most
   ``MAX_TIMEOUT_SECONDS`` (3,590 s), 10 s inside the hook ``timeout`` in hooks.json
   (3,600 s). The request declares what is left of it (``client_deadline_ms``), so the
   proxy answers, and ends any held approval, before it. A watchdog thread applies the
   fail policy and exits 0 when it expires, even if the proxy is trickling bytes (an HTTP
   socket timeout only bounds each read), because Codex lets the call run when its own
   hook timeout fires. After the answer is written, the kept T's write gets at most
   ``HOOK_BUDGET_WRITE_WAIT_SECONDS`` (0.25 s) before the process exits.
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
   the OS reports it (``socket.gethostname()``), so the dashboard can tell terminals on
   different machines apart. It is display-only, never a verdict input; no environment
   value is read for it. A failing or empty name sends no ``host``. Opt out with
   ``"send_host_identity": false`` in ``modelwarden/hooks.json`` or
   MODELWARDEN_HOOKS_SEND_HOST_IDENTITY=0; ``cwd`` and the session are sent either way.
10. Under the same setting, the call carries the Codex thread name of this session as
   ``terminal_name`` (source ``codex_thread_name``), read from the last 256 KiB of
   ``$CODEX_HOME/session_index.jsonl`` (the newest line naming this session wins), with
   hidden characters removed and at most 120 characters. It is display only (line 3 of the
   dashboard's Terminal column) and never reaches the judge. A missing or unreadable index,
   an unnamed thread or any error sends no name, and the dashboard shows the session ID.
"""

from __future__ import annotations

import errno
import hashlib
import http.client
import json
import os
import re
import socket
import ssl
import stat
import sys
import threading
import time
import unicodedata
from pathlib import Path
from typing import Any, Mapping
from urllib.parse import urlsplit

# Codex's own PreToolUse ``timeout`` in hooks.json. Codex 0.169.0 honours 3600 s (a hook
# answering at 3,500 s was neither killed nor ignored; plan hook-deadline-follows-timeout-020,
# step 0). On a timeout Codex runs the call, so the hook's wait stays the margin inside it.
AGENT_HOOK_TIMEOUT_SECONDS = 3600.0
AGENT_HOOK_MARGIN_SECONDS = 10.0
MAX_TIMEOUT_SECONDS = AGENT_HOOK_TIMEOUT_SECONDS - AGENT_HOOK_MARGIN_SECONDS
# The proxy's time for one call (T) before it has said one: 240 s (wire contract v1.1).
DEFAULT_HOOK_BUDGET_MS = 240_000
# The built-in wait at T = 240 s: the proxy's 240 s, Codex's held approval (840 s), its 5 s
# grace and a 5 s margin (contract v1.1: 1,090 s), plus 10 s for the transcript read and the
# key before the request is sent.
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
STOP_TIMEOUT_SECONDS = 10.0
STOP_MAX_TIMEOUT_SECONDS = 30.0
STOP_FINAL_RESPONSE_MAX_BYTES = 16 * 1024
DEFAULT_CONNECT_TIMEOUT_MS = 1000
DEFAULT_FAILOVER_COOLDOWN_MS = 15000
ENDPOINT_HEALTH_FILE = "endpoint-health.json"
ENDPOINT_HEALTH_MAX_BYTES = 16 * 1024
CA_CERT_MAX_BYTES = 256 * 1024
MAX_STATE_BYTES = 64 * 1024
MAX_KEY_BYTES = 16 * 1024
MAX_RESPONSE_BYTES = 64 * 1024
# Larger response ceiling solely for /v1/hooks/tool-outcome redaction responses (JSON-escaped 512 KiB + envelope).
MAX_OUTCOME_RESPONSE_BYTES = 4 * 1024 * 1024
MAX_REASON_CHARS = 600
# `\Z`, not `$`: Python's `$` also matches before a final newline, so `Bash\n`
# would pass as a label and break a record across two lines.
AUDIT_URL_PATTERN = re.compile(r"^/admin/audit\?event_id=[0-9a-fA-F-]{36}\Z")
DETAIL_LABEL = re.compile(r"^[A-Za-z0-9_.:-]{1,120}\Z")
KEY_FILES = ("hooks-client-key", "client-api-key")
FALSE_VALUES = ("0", "false", "no", "off")
# Judge context (mirrors the Claude Code plugin, 0.3.30). The plugin keeps no message count,
# per-message cut or total of its own (owner 2026-11-24, plan hook-deadline-follows-timeout-020):
# every message and tool-call record of the read window goes whole, and the proxy's judge
# budget decides what the judge reads, exactly as on /v1. Only the read windows (I/O bounds)
# and the transport limit below remain.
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
CONTEXT_LATEST_REQUESTS_MARK = "1"
_GATEWAY_LABEL = re.compile(r"\A[A-Za-z0-9._-]+\Z")


def sanitize_label(value: Any, max_bytes: int = 256) -> str | None:
    """Deterministically normalize a tool_use_id (max 256) or agent_id (max 128)
    to satisfy hook_gateway::is_label ([A-Za-z0-9._-]), matching dedupe::normalize_call_id."""
    if not isinstance(value, str) or value == "":
        return None
    encoded = value.encode("utf-8")
    if len(encoded) <= max_bytes and _GATEWAY_LABEL.match(value):
        return value
    return "mw_" + hashlib.sha256(encoded).hexdigest()


# Optional user-configured workspace wake and agent-relay patterns driven by
# MODELWARDEN_WAKE_NOTICE_REGEX and MODELWARDEN_AGENT_RELAY_REGEX (default empty / inert).
_WAKE_CACHE: tuple[str, re.Pattern[str] | None] = ("", None)
_RELAY_CACHE: tuple[str, re.Pattern[str] | None] = ("", None)


def _optional_env_regex(
    env_name: str, cache: tuple[str, re.Pattern[str] | None]
) -> tuple[str, re.Pattern[str] | None]:
    raw = (os.environ.get(env_name) or "").strip()
    if raw == cache[0]:
        return cache
    if not raw or len(raw) > 4096:
        return (raw, None)
    try:
        return (raw, re.compile(raw))
    except re.error:
        return (raw, None)


def _is_wake_line(text: str) -> bool:
    global _WAKE_CACHE
    _WAKE_CACHE = _optional_env_regex("MODELWARDEN_WAKE_NOTICE_REGEX", _WAKE_CACHE)
    return _WAKE_CACHE[1] is not None and _WAKE_CACHE[1].search(text) is not None


def _agent_relay(text: str) -> bool:
    """Whether ``text`` is a post relayed from another agent (not a person's)."""
    global _RELAY_CACHE
    _RELAY_CACHE = _optional_env_regex("MODELWARDEN_AGENT_RELAY_REGEX", _RELAY_CACHE)
    pattern = _RELAY_CACHE[1]
    if pattern is None:
        return False
    found = pattern.match(text)
    if found is None:
        return False
    if found.lastindex:
        who = (found.groupdict().get("who") or found.group(1) or "").strip()
        return bool(who) and not who.endswith("(person)")
    return "(person)" not in found.group(0)


# Rendered records are `[tool call ...]` / `[tool result ...]`. The same prefix inside transcript
# text (including Unicode NFKD/confusable/zero-width look-alikes and backslash-prefixed forms) is
# replaced with `[text, not a record: tool call/result`, matching Claude Code / OpenCode / Pi and
# judge_context::escape_records.
_RECORD_PREFIX = re.compile(r"\\?\[[\s*_`~]*tool[\s_\-.:]*(call|result)")
_ASCII_RECORD_SAFE = re.compile(r"\A[\x20-\x5a\x5d-\x7e\r\n\t]*\Z")
_EXTRA_INVISIBLE = frozenset("\u115f\u1160\u2800\u3164\uffa0")
_CONFUSABLES: dict[str, str] = {}
for _plain, _alikes in (
    ("a", "аɑα"),
    ("c", "сϲᴄ"),
    ("e", "еҽ℮"),
    ("l", "ӏǀ1|"),
    ("o", "оοօᴏ0"),
    ("r", "гᴦ"),
    ("s", "ѕꜱ"),
    ("t", "тτ"),
    ("u", "υսᴜ"),
    ("-", "‐‑‒–—―−﹘﹣"),
    ("[", "【〔〚⟦❲⁅⦋"),
):
    for _alike in _alikes:
        _CONFUSABLES[_alike] = _plain


def _is_invisible(ch: str) -> bool:
    if ch in _EXTRA_INVISIBLE:
        return True
    cat = unicodedata.category(ch)
    return cat == "Cf" or cat.startswith("M")


def _record_skeleton(text: str) -> tuple[str, list[tuple[int, int]]]:
    skeleton_chars: list[str] = []
    origins: list[tuple[int, int]] = []
    for index, original in enumerate(text):
        start = index
        end = index + 1
        for decomposed in unicodedata.normalize("NFKD", original):
            if _is_invisible(decomposed):
                continue
            for lower in decomposed.lower():
                mapped = _CONFUSABLES.get(lower, lower)
                skeleton_chars.append(mapped)
                for _ in mapped:
                    origins.append((start, end))
    return "".join(skeleton_chars), origins


def escape_records(text: str) -> str:
    """Mark record prefixes as text (NFKD + confusables + invisible strip); idempotent."""
    source = str(text)
    if _ASCII_RECORD_SAFE.match(source):
        return source
    skeleton, origins = _record_skeleton(source)
    parts: list[str] = []
    copied = 0
    for found in _RECORD_PREFIX.finditer(skeleton):
        start = origins[found.start()][0]
        end = origins[found.end() - 1][1]
        if start < copied:
            continue
        parts.append(source[copied:start])
        parts.append(f"[text, not a record: tool {found.group(1)}")
        copied = end
    parts.append(source[copied:])
    return "".join(parts)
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


# Windows private-file rule. NTFS has no POSIX mode bits: Python's
# st_mode only mirrors the read-only attribute, so `st_mode & 0o022` rejected every writable file. On
# Windows the open handle's owner and DACL decide instead. The decision is a pure function (tested on Linux); the
# reader uses ctypes and runs on Windows. The trusted SID sets below are validated against live Windows ACLs.
WINDOWS_SID_SYSTEM = "S-1-5-18"
WINDOWS_SID_ADMINISTRATORS = "S-1-5-32-544"
WINDOWS_SID_OWNER_RIGHTS = "S-1-3-4"
WINDOWS_ACE_ALLOWED = 0
WINDOWS_ACE_DENIED = 1
WINDOWS_INHERIT_ONLY = 0x08
WINDOWS_WRITE_RIGHTS = (
    (0x00000002, "FILE_WRITE_DATA"),
    (0x00000004, "FILE_APPEND_DATA"),
    (0x00010000, "DELETE"),
    (0x00040000, "WRITE_DAC"),
    (0x00080000, "WRITE_OWNER"),
    (0x02000000, "MAXIMUM_ALLOWED"),
    (0x10000000, "GENERIC_ALL"),
    (0x40000000, "GENERIC_WRITE"),
)
WINDOWS_READ_RIGHTS = ((0x00000001, "FILE_READ_DATA"), (0x80000000, "GENERIC_READ"))
# On a folder only: 0x40 lets the holder delete any file inside (on a file the same bit is FILE_EXECUTE).
WINDOWS_FOLDER_RIGHTS = ((0x00000040, "FILE_DELETE_CHILD"),)
WINDOWS_ATTRIBUTE_DIRECTORY = 0x10
WINDOWS_ATTRIBUTE_REPARSE_POINT = 0x400


def _on_windows() -> bool:
    """The hook's platform predicate for its Windows file rule (tests replace it)."""
    return sys.platform == "win32"


def windows_owner_refusal(name: str, owner: str, user: str) -> str | None:
    """None when ``owner`` may own a hooks-mode file (this user, or Administrators for a file
    written from an elevated token), else the reason."""
    if owner in (user, WINDOWS_SID_ADMINISTRATORS):
        return None
    return f"{name} is owned by {owner}, not by this user ({user})"


def windows_acl_refusal(
    name: str,
    owner: str,
    aces: list[tuple[int, int, int, str]] | None,
    user: str,
    *,
    private: bool,
    folder: bool = False,
) -> str | None:
    """Pure Windows ACL check: None when the file may be read, else a reason naming the file,
    the SID and the right. ``aces`` is None for a NULL DACL, else (type, flags, mask, SID) in DACL
    order. Deny entries only take rights away; inherit-only entries do not apply to the file;
    READ_CONTROL, SYNCHRONIZE and attribute or EA rights are not refused. A ``folder`` also refuses
    FILE_DELETE_CHILD, which POSIX's 0o077 check on the budget folder refuses too."""
    refusal = windows_owner_refusal(name, owner, user)
    if refusal is not None:
        return refusal
    if aces is None:
        return f"{name} has a NULL DACL, which gives everyone full access"
    trusted = (user, WINDOWS_SID_SYSTEM, WINDOWS_SID_ADMINISTRATORS)
    # OWNER RIGHTS speaks only for the owner, so it is trusted only once the owner is verified. CPython 3.13+
    # gives every os.mkdir(mode=0o700) folder on Windows D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;OW), and
    # the controller's and the hook's folders are made that way.
    if refusal is None:
        trusted += (WINDOWS_SID_OWNER_RIGHTS,)
    rights = WINDOWS_WRITE_RIGHTS + (WINDOWS_READ_RIGHTS if private else ()) + (WINDOWS_FOLDER_RIGHTS if folder else ())
    for ace_type, flags, mask, sid in aces:
        if ace_type == WINDOWS_ACE_DENIED:
            continue
        if ace_type != WINDOWS_ACE_ALLOWED:
            return f"{name} has an access entry of type {ace_type}, which this check does not read"
        if flags & WINDOWS_INHERIT_ONLY or sid in trusted:
            continue
        for bit, right in rights:
            if mask & bit:
                return f"{name} grants {right} to {sid}"
    return None


def windows_attributes_refusal(name: str, attributes: int, *, directory: bool) -> str | None:
    """A reparse point (symbolic link, junction) is never followed, so it is refused (Windows has
    no O_NOFOLLOW); the object must also be the kind expected."""
    if attributes & WINDOWS_ATTRIBUTE_REPARSE_POINT:
        return f"{name} is a link or junction"
    if bool(attributes & WINDOWS_ATTRIBUTE_DIRECTORY) != directory:
        return f"{name} is not a {'directory' if directory else 'regular file'}"
    return None


_WINDOWS_API: Any = None


def _windows_api() -> Any:
    """advapi32 and kernel32 through ctypes, declared once (Windows only)."""
    global _WINDOWS_API
    if _WINDOWS_API is not None:
        return _WINDOWS_API
    import ctypes
    from ctypes import wintypes
    from types import SimpleNamespace

    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    handle, pointer = ctypes.c_void_p, ctypes.POINTER

    class FileInformation(ctypes.Structure):
        _fields_ = [("attributes", wintypes.DWORD), ("created", wintypes.FILETIME),
                    ("accessed", wintypes.FILETIME), ("written", wintypes.FILETIME),
                    ("volume", wintypes.DWORD), ("size_high", wintypes.DWORD), ("size_low", wintypes.DWORD),
                    ("links", wintypes.DWORD), ("index_high", wintypes.DWORD), ("index_low", wintypes.DWORD)]

    class AclSize(ctypes.Structure):
        _fields_ = [("count", wintypes.DWORD), ("used", wintypes.DWORD), ("free", wintypes.DWORD)]

    class TokenUser(ctypes.Structure):
        _fields_ = [("sid", ctypes.c_void_p), ("attributes", wintypes.DWORD)]

    def declare(function: Any, arguments: list[Any], result: Any) -> Any:
        function.argtypes, function.restype = arguments, result
        return function

    _WINDOWS_API = SimpleNamespace(
        ctypes=ctypes, FileInformation=FileInformation, AclSize=AclSize, TokenUser=TokenUser,
        invalid=ctypes.c_void_p(-1).value,
        create_file=declare(kernel32.CreateFileW, [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p,
                                                   wintypes.DWORD, wintypes.DWORD, handle], handle),
        file_information=declare(kernel32.GetFileInformationByHandle, [handle, pointer(FileInformation)], wintypes.BOOL),
        close=declare(kernel32.CloseHandle, [handle], wintypes.BOOL),
        local_free=declare(kernel32.LocalFree, [ctypes.c_void_p], ctypes.c_void_p),
        current_process=declare(kernel32.GetCurrentProcess, [], handle),
        security_info=declare(advapi32.GetSecurityInfo, [handle, wintypes.DWORD, wintypes.DWORD,
                                                         pointer(ctypes.c_void_p), pointer(ctypes.c_void_p),
                                                         pointer(ctypes.c_void_p), pointer(ctypes.c_void_p),
                                                         pointer(ctypes.c_void_p)], wintypes.DWORD),
        acl_information=declare(advapi32.GetAclInformation, [ctypes.c_void_p, pointer(AclSize), wintypes.DWORD,
                                                             wintypes.DWORD], wintypes.BOOL),
        get_ace=declare(advapi32.GetAce, [ctypes.c_void_p, wintypes.DWORD, pointer(ctypes.c_void_p)], wintypes.BOOL),
        sid_string=declare(advapi32.ConvertSidToStringSidW, [ctypes.c_void_p, pointer(ctypes.c_void_p)], wintypes.BOOL),
        open_token=declare(advapi32.OpenProcessToken, [handle, wintypes.DWORD, pointer(handle)], wintypes.BOOL),
        token_information=declare(advapi32.GetTokenInformation, [handle, wintypes.DWORD, ctypes.c_void_p,
                                                                 wintypes.DWORD, pointer(wintypes.DWORD)], wintypes.BOOL),
    )
    return _WINDOWS_API


def _windows_error(what: str) -> OSError:
    error = _windows_api().ctypes.get_last_error()
    return (FileNotFoundError if error in (2, 3) else OSError)(error, f"{what} failed")


def windows_open(path: Path, *, directory: bool) -> int:
    """A handle on ``path`` itself, never a reparse point's target (FILE_FLAG_OPEN_REPARSE_POINT
    stands in for O_NOFOLLOW). FileNotFoundError when missing, HookFailure for a link or the
    wrong kind of object, OSError otherwise. The caller closes it."""
    api = _windows_api()
    access = (0x00020000 | 0x0080) if directory else 0x80000000  # READ_CONTROL|FILE_READ_ATTRIBUTES, GENERIC_READ
    flags = 0x00200000 | (0x02000000 if directory else 0)  # OPEN_REPARSE_POINT, BACKUP_SEMANTICS (directories)
    handle = api.create_file(str(path), access, 0x7, None, 3, flags, None)  # share all, OPEN_EXISTING
    if handle is None or handle == api.invalid:
        raise _windows_error("CreateFileW")
    try:
        information = api.FileInformation()
        if not api.file_information(handle, api.ctypes.byref(information)):
            raise _windows_error("GetFileInformationByHandle")
        refusal = windows_attributes_refusal(path.name, information.attributes, directory=directory)
        if refusal is not None:
            raise HookFailure(refusal)
    except BaseException:
        api.close(handle)
        raise
    return handle


def windows_close(handle: int) -> None:
    _windows_api().close(handle)


def _windows_sid_text(sid: int) -> str:
    api = _windows_api()
    text = api.ctypes.c_void_p()
    if not sid or not api.sid_string(sid, api.ctypes.byref(text)) or not text.value:
        raise _windows_error("ConvertSidToStringSidW")
    try:
        return api.ctypes.wstring_at(text.value)
    finally:
        api.local_free(text)


def _windows_user_sid() -> str:
    api = _windows_api()
    token = api.ctypes.c_void_p()
    if not api.open_token(api.current_process(), 0x0008, api.ctypes.byref(token)) or not token.value:  # TOKEN_QUERY
        raise _windows_error("OpenProcessToken")
    try:
        needed = api.ctypes.c_ulong()
        api.token_information(token, 1, None, 0, api.ctypes.byref(needed))  # TokenUser
        if not needed.value:
            raise _windows_error("GetTokenInformation")
        buffer = api.ctypes.create_string_buffer(needed.value)
        if not api.token_information(token, 1, buffer, needed.value, api.ctypes.byref(needed)):
            raise _windows_error("GetTokenInformation")
        return _windows_sid_text(api.ctypes.cast(buffer, api.ctypes.POINTER(api.TokenUser)).contents.sid)
    finally:
        api.close(token)


def windows_security(handle: int) -> tuple[str, list[tuple[int, int, int, str]] | None, str]:
    """(owner SID, DACL entries or None for a NULL DACL, this process's user SID), read from the
    open handle with GetSecurityInfo, so the name is never looked up a second time. An entry of a
    type other than basic allow or deny is kept with mask 0 and no SID (the decision refuses it)."""
    api = _windows_api()
    ctypes = api.ctypes
    owner, dacl, descriptor = ctypes.c_void_p(), ctypes.c_void_p(), ctypes.c_void_p()
    status = api.security_info(handle, 1, 0x1 | 0x4, ctypes.byref(owner), None, ctypes.byref(dacl), None,
                               ctypes.byref(descriptor))  # SE_FILE_OBJECT; OWNER | DACL
    if status != 0:
        raise OSError(status, "GetSecurityInfo failed")
    try:
        owner_sid = _windows_sid_text(owner.value)
        if not dacl.value:
            return owner_sid, None, _windows_user_sid()
        size = api.AclSize()
        if not api.acl_information(dacl, ctypes.byref(size), ctypes.sizeof(size), 2):  # AclSizeInformation
            raise _windows_error("GetAclInformation")
        aces = []
        for index in range(size.count):
            ace = ctypes.c_void_p()
            if not api.get_ace(dacl, index, ctypes.byref(ace)) or not ace.value:
                raise _windows_error("GetAce")
            ace_type, flags = ctypes.c_ubyte.from_address(ace.value).value, ctypes.c_ubyte.from_address(ace.value + 1).value
            if ace_type in (WINDOWS_ACE_ALLOWED, WINDOWS_ACE_DENIED):
                mask = ctypes.c_uint32.from_address(ace.value + 4).value
                aces.append((ace_type, flags, mask, _windows_sid_text(ace.value + 8)))
            else:
                aces.append((ace_type, flags, 0, ""))
        return owner_sid, aces, _windows_user_sid()
    finally:
        api.local_free(descriptor)


def windows_descriptor_refusal(name: str, descriptor: int, *, private: bool) -> str | None:
    """The Windows rule for an open file descriptor; any failure to read it refuses (fail-closed)."""
    try:
        import msvcrt

        owner, aces, user = windows_security(msvcrt.get_osfhandle(descriptor))
    except Exception:  # noqa: BLE001 - an unreadable owner or DACL is a refusal, never a pass
        return f"{name}'s owner and access list could not be read"
    return windows_acl_refusal(name, owner, aces, user, private=private)


def windows_directory_refusal(path: Path, *, private: bool) -> str | None:
    """The same rule for a directory, opened without following a reparse point."""
    try:
        handle = windows_open(path, directory=True)
    except HookFailure as failure:
        return str(failure)
    except Exception:  # noqa: BLE001 - fail-closed
        return f"{path.name} could not be opened"
    try:
        owner, aces, user = windows_security(handle)
    except Exception:  # noqa: BLE001 - fail-closed
        return f"{path.name}'s owner and access list could not be read"
    finally:
        windows_close(handle)
    return windows_acl_refusal(path.name, owner, aces, user, private=private, folder=True)


def windows_file_descriptor(path: Path) -> int:
    """A read-only descriptor on ``path`` itself (never through a reparse point)."""
    import msvcrt

    handle = windows_open(path, directory=False)
    try:
        return msvcrt.open_osfhandle(handle, os.O_RDONLY)
    except BaseException:
        windows_close(handle)
        raise


def _open_owned_file(path: Path) -> int:
    """POSIX: O_NOFOLLOW and O_NONBLOCK (a FIFO opens at once and fails the regular-file
    check). Windows: a handle on the file itself, a reparse point refused."""
    if _on_windows():
        try:
            return windows_file_descriptor(path)
        except HookFailure:
            raise
        except Exception as error:  # noqa: BLE001 - any open failure reads as unreadable
            raise HookFailure(f"{path.name} is unreadable") from error
    try:
        return os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    except OSError as error:
        raise HookFailure(f"{path.name} is unreadable") from error


def _owner_refusal(name: str, descriptor: int, info: os.stat_result, *, private: bool) -> str | None:
    """POSIX: the owner uid and the group/other mode bits. Windows: the owner and DACL (D6)."""
    if _on_windows():
        return windows_descriptor_refusal(name, descriptor, private=private)
    if hasattr(os, "getuid") and info.st_uid != os.getuid():
        return f"{name} is owned by another user"
    if info.st_mode & (0o077 if private else 0o022):
        return f"{name} is accessible to other users"
    return None


def _owner_matches(descriptor: int, info: os.stat_result) -> bool:
    """Owner part only (the transcript read): this user on POSIX; this user or Administrators on
    Windows, read from the handle. Any failure reads as a mismatch."""
    if _on_windows():
        try:
            import msvcrt

            owner, _aces, user = windows_security(msvcrt.get_osfhandle(descriptor))
        except Exception:  # noqa: BLE001 - optional context: a mismatch, never an error
            return False
        return windows_owner_refusal("", owner, user) is None
    return not (hasattr(os, "getuid") and info.st_uid != os.getuid())


def _owned_private_text(path: Path, limit: int, *, private: bool) -> str:
    """Read a small file that must belong to the current user (and, for secrets, be
    unreadable by others). Raises HookFailure with a short reason. O_NONBLOCK: a FIFO in the
    file's place (state, key, kept T) opens at once and fails the regular-file check instead of
    blocking the hook before the watchdog can answer. On Windows the owner and DACL of
    the open handle decide, and a reparse point is refused."""
    descriptor = _open_owned_file(path)
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode):
            raise HookFailure(f"{path.name} is not a regular file")
        refusal = _owner_refusal(path.name, descriptor, info, private=private)
        if refusal is not None:
            raise HookFailure(refusal)
        if info.st_size > limit:
            raise HookFailure(f"{path.name} is too large")
        with os.fdopen(descriptor, "rb", closefd=False) as handle:
            return handle.read(limit + 1).decode("utf-8")
    except UnicodeDecodeError as error:
        raise HookFailure(f"{path.name} is not UTF-8") from error
    finally:
        os.close(descriptor)


_AUTHORITY_RE = re.compile(r"^(https?)://([^/?#\\]*)", re.IGNORECASE)
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")
_SPACE_OR_BS_RE = re.compile(r"[\s\\]")
_ASCII_HOST_RE = re.compile(r"\A[a-z0-9.-]+\Z")
_IPV6_HOST_RE = re.compile(r"\A\[[0-9a-f:.]+\]\Z")
_NUMERIC_IPV4_LIKE_RE = re.compile(
    r"\A(?:0x[0-9a-f]+|0[0-7]+|[0-9]+)(?:\.(?:0x[0-9a-f]+|0[0-7]+|[0-9]+)){0,3}\Z",
    re.IGNORECASE,
)
_CANONICAL_IPV4_RE = re.compile(
    r"\A(?:0|[1-9][0-9]{0,2})(?:\.(?:0|[1-9][0-9]{0,2})){3}\Z"
)
_ENCODED_TRAVERSAL_RE = re.compile(r"%(?:2e|2f|5c)", re.IGNORECASE)
_BAD_PERCENT_RE = re.compile(r"%(?![0-9a-f]{2})", re.IGNORECASE)


def _is_canonical_ipv4(host: str) -> bool:
    if not _CANONICAL_IPV4_RE.match(host):
        return False
    return all(0 <= int(octet) <= 255 for octet in host.split("."))


def _is_strict_loopback_host(hostname: str) -> bool:
    host = hostname.lower().strip("[]")
    if host in ("localhost", "::1"):
        return True
    if _is_canonical_ipv4(host) and host.startswith("127."):
        return True
    return False


def _local_hostname(hostname: str) -> bool:
    host = hostname.lower().strip("[]")
    dns_host = host.rstrip(".")
    return (
        dns_host == "localhost"
        or dns_host.endswith(".localhost")
        or dns_host in (
            "localhost.localdomain",
            "localhost6",
            "localhost6.localdomain6",
            "ip6-localhost",
            "ip6-loopback",
        )
        or (bool(re.fullmatch(r"127\.\d+\.\d+\.\d+", host)) and _is_canonical_ipv4(host))
        or host in ("0.0.0.0", "::1", "::", "::ffff:0:0")
        or bool(re.fullmatch(r"::(?:ffff:)?7f[0-9a-f]{2}:[0-9a-f]{1,4}", host))
    )


def inspect_destination(raw: Any) -> dict[str, Any]:
    """K-72 destination inspection: rejects malformed URLs, numeric IPv4 aliases,
    dot/encoded path traversals, control characters, backslashes, and userinfo."""
    invalid = {"parsed": False, "local": True, "comparable": False, "origin": None, "remote_exempt": False}
    if not isinstance(raw, str) or not raw.strip():
        return invalid
    value = raw.strip()
    try:
        parsed = urlsplit(value)
        port_num = parsed.port
    except ValueError:
        return invalid
    if parsed.scheme.lower() not in ("http", "https") or not parsed.hostname:
        return invalid
    match = _AUTHORITY_RE.match(value)
    if not match:
        return invalid
    scheme = match.group(1).lower()
    authority = match.group(2)
    host_port = authority[authority.rfind("@") + 1 :] if "@" in authority else authority
    raw_port: str | None = None
    if host_port.startswith("["):
        end = host_port.find("]")
        if end < 0:
            return invalid
        raw_host = host_port[: end + 1].lower()
        tail = host_port[end + 1 :]
        if tail:
            if not tail.startswith(":"):
                return invalid
            raw_port = tail[1:]
    else:
        colon = host_port.rfind(":")
        if colon >= 0:
            raw_host = host_port[:colon].lower()
            raw_port = host_port[colon + 1 :]
        else:
            raw_host = host_port.lower()
    rest = value[match.end() :]
    raw_path = re.split(r"[?#]", rest, maxsplit=1)[0]
    host = parsed.hostname.lower()
    ascii_host = bool(_IPV6_HOST_RE.match(raw_host) if raw_host.startswith("[") else _ASCII_HOST_RE.match(raw_host))
    numeric_alias = bool(_NUMERIC_IPV4_LIKE_RE.match(raw_host)) and not _is_canonical_ipv4(raw_host)
    valid_port = raw_port is None or (raw_port.isdigit() and 1 <= int(raw_port) <= 65535)
    safe_path = (
        not any(part in (".", "..") for part in raw_path.split("/"))
        and _ENCODED_TRAVERSAL_RE.search(raw_path) is None
        and _BAD_PERCENT_RE.search(raw_path) is None
    )
    local = _local_hostname(host) or numeric_alias
    effective_port = port_num if port_num is not None else (443 if scheme == "https" else 80)
    origin_host = f"[{host}]" if ":" in host and not host.startswith("[") else host
    origin = f"{scheme}://{origin_host}:{effective_port}"
    comparable = (
        scheme == parsed.scheme.lower()
        and ascii_host
        and not numeric_alias
        and valid_port
        and safe_path
        and _CONTROL_RE.search(raw) is None
        and _SPACE_OR_BS_RE.search(value) is None
        and "@" not in authority
        and "?" not in value
        and "#" not in value
    )
    remote_exempt = (not local) and ascii_host and (not numeric_alias) and scheme == parsed.scheme.lower()
    return {
        "parsed": True,
        "local": local,
        "comparable": comparable,
        "origin": origin,
        "remote_exempt": remote_exempt,
    }


def display_base_url(base_url: str) -> str:
    """Sanitized base URL for user-facing audit links and diagnostics (no userinfo/query/fragment)."""
    try:
        parts = urlsplit(base_url)
        if parts.scheme.lower() not in ("http", "https") or not parts.hostname:
            return "the configured proxy"
        host = f"[{parts.hostname}]" if ":" in parts.hostname else parts.hostname
        port = f":{parts.port}" if parts.port is not None else ""
        path = parts.path.rstrip("/")
        return f"{parts.scheme.lower()}://{host}{port}{'' if path == '/' else path}"
    except ValueError:
        return "the configured proxy"


def _codex_hooks_installed_in_config(home: Path) -> bool:
    """Whether ``$CODEX_HOME/config.toml`` still contains ModelWarden's managed hooks block."""
    cfg = home / "config.toml"
    try:
        descriptor = os.open(cfg, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    except OSError:
        return False
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode) or info.st_size > 1024 * 1024:
            return False
        with os.fdopen(descriptor, "rb", closefd=False) as handle:
            text = handle.read(1024 * 1024).decode("utf-8", errors="replace")
        return "# BEGIN MODELWARDEN CODEX HOOKS" in text or "modelwarden-codex@modelwarden-codex-local" in text
    except OSError:
        return False
    finally:
        os.close(descriptor)


def normalize_base_url(raw: str) -> str:
    base = raw.strip().rstrip("/")
    return base[:-3] if base.endswith("/v1") else base


def _normalize_priority(value: Any, fallback: int = 1) -> int:
    if isinstance(value, bool):
        return fallback
    if isinstance(value, int) and value >= 1:
        return value
    return fallback


def fnv1a_32(text: str | None) -> int:
    """Deterministic 32-bit FNV-1a hash over UTF-8 bytes (matches JS/TS plugins bit-for-bit)."""
    data = (text if isinstance(text, str) else "").encode("utf-8")
    h = 0x811C9DC5
    for byte in data:
        h ^= byte
        h = (h * 0x01000193) & 0xFFFFFFFF
    return h


def endpoint_health_file_path(env: Mapping[str, str]) -> Path | None:
    directory = session_mode_dir(env)
    return directory / ENDPOINT_HEALTH_FILE if directory is not None else None


def read_endpoint_health(env: Mapping[str, str]) -> dict[str, Any]:
    """Read local owner-only endpoint-health.json (O_NOFOLLOW, regular file, 0600, <= 16 KiB)."""
    empty: dict[str, Any] = {"version": 1, "unhealthy": {}}
    path = endpoint_health_file_path(env)
    if path is None:
        return empty
    try:
        text = _owned_private_text(path, ENDPOINT_HEALTH_MAX_BYTES, private=True)
        if len(text.encode("utf-8")) > ENDPOINT_HEALTH_MAX_BYTES:
            return empty
        doc = json.loads(text)
        if not isinstance(doc, dict) or doc.get("version") != 1 or not isinstance(doc.get("unhealthy"), dict):
            return empty
        unhealthy: dict[str, dict[str, int]] = {}
        for key, entry in doc["unhealthy"].items():
            if (
                isinstance(key, str)
                and key
                and isinstance(entry, dict)
                and isinstance(entry.get("unhealthy_until_ms"), int)
                and not isinstance(entry.get("unhealthy_until_ms"), bool)
                and entry["unhealthy_until_ms"] > 0
            ):
                unhealthy[key] = {"unhealthy_until_ms": entry["unhealthy_until_ms"]}
        return {"version": 1, "unhealthy": unhealthy}
    except Exception:  # noqa: BLE001 - corrupt/symlink/missing cache never fails the hook
        return empty


def write_endpoint_health(
    state: Mapping[str, Any],
    env: Mapping[str, str],
    *,
    now_ms: int | None = None,
) -> bool:
    """Atomically write endpoint-health.json (0600) via temp+rename; swallows all errors."""
    path = endpoint_health_file_path(env)
    if path is None:
        return False
    temporary: Path | None = None
    try:
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        if _on_windows():
            if windows_directory_refusal(path.parent, private=False) is not None:
                return False
        else:
            dir_info = os.lstat(path.parent)
            if not stat.S_ISDIR(dir_info.st_mode):
                return False
            if hasattr(os, "getuid") and (dir_info.st_uid != os.getuid() or (dir_info.st_mode & 0o022)):
                return False
            try:
                target_info = os.lstat(path)
                if stat.S_ISLNK(target_info.st_mode) or not stat.S_ISREG(target_info.st_mode):
                    return False
                if hasattr(os, "getuid") and target_info.st_uid != os.getuid():
                    return False
            except FileNotFoundError:
                pass
        raw_unhealthy = state.get("unhealthy") if isinstance(state, Mapping) else {}
        unhealthy: dict[str, dict[str, int]] = {}
        if isinstance(raw_unhealthy, Mapping):
            for key, entry in raw_unhealthy.items():
                if (
                    isinstance(key, str)
                    and key
                    and isinstance(entry, Mapping)
                    and isinstance(entry.get("unhealthy_until_ms"), int)
                    and not isinstance(entry.get("unhealthy_until_ms"), bool)
                    and entry["unhealthy_until_ms"] > 0
                    and (now_ms is None or entry["unhealthy_until_ms"] > now_ms)
                ):
                    unhealthy[key] = {"unhealthy_until_ms": entry["unhealthy_until_ms"]}
        serialized = json.dumps({"version": 1, "unhealthy": unhealthy}, separators=(",", ":")).encode("utf-8")
        if len(serialized) > ENDPOINT_HEALTH_MAX_BYTES:
            return False
        temporary = path.parent / f".{ENDPOINT_HEALTH_FILE}.{os.getpid()}.{int(time.time() * 1000)}.{os.urandom(4).hex()}.tmp"
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(temporary, flags, 0o600)
        try:
            if not _on_windows() and hasattr(os, "fchmod"):
                try:
                    os.fchmod(fd, 0o600)
                except OSError:
                    pass
            with os.fdopen(fd, "wb") as handle:
                handle.write(serialized)
        except BaseException:
            try:
                os.close(fd)
            except OSError:
                pass
            raise
        os.replace(temporary, path)
        temporary = None
        return True
    except Exception:  # noqa: BLE001 - health cache write must never fail a hook
        if temporary is not None:
            try:
                os.unlink(temporary)
            except OSError:
                pass
        return False


def mark_endpoint_unhealthy(
    base_url: str,
    env: Mapping[str, str],
    *,
    now_ms: int | None = None,
    cooldown_ms: int = DEFAULT_FAILOVER_COOLDOWN_MS,
) -> bool:
    now_val = int(time.time() * 1000) if now_ms is None else int(now_ms)
    key = normalize_base_url(base_url)
    health = read_endpoint_health(env)
    health["unhealthy"][key] = {"unhealthy_until_ms": now_val + max(1, int(cooldown_ms))}
    return write_endpoint_health(health, env, now_ms=now_val)


def clear_endpoint_unhealthy(
    base_url: str,
    env: Mapping[str, str],
    *,
    now_ms: int | None = None,
) -> bool:
    now_val = int(time.time() * 1000) if now_ms is None else int(now_ms)
    key = normalize_base_url(base_url)
    health = read_endpoint_health(env)
    if key not in health["unhealthy"]:
        return False
    del health["unhealthy"][key]
    return write_endpoint_health(health, env, now_ms=now_val)


def order_endpoints(
    endpoints: list[dict[str, Any]],
    *,
    session_id: str | None = None,
    conversation_id: str | None = None,
    health_state: Mapping[str, Any] | None = None,
    now_ms: int | None = None,
) -> list[dict[str, Any]]:
    """Partition endpoints into ready vs cooling-down, order by ascending priority,
    and rotate equal-priority groups deterministically via 32-bit FNV-1a."""
    if not endpoints:
        return []
    now_val = int(time.time() * 1000) if now_ms is None else int(now_ms)
    unhealthy = health_state.get("unhealthy") if isinstance(health_state, Mapping) and isinstance(health_state.get("unhealthy"), Mapping) else {}
    sticky_key = session_id if isinstance(session_id, str) and session_id else (conversation_id if isinstance(conversation_id, str) else "")
    ready: list[dict[str, Any]] = []
    cooling: list[dict[str, Any]] = []
    for ep in endpoints:
        if not isinstance(ep, dict):
            continue
        raw_url = ep.get("base_url") or ep.get("baseUrl")
        if not isinstance(raw_url, str) or not raw_url.strip():
            continue
        norm = normalize_base_url(raw_url)
        record = unhealthy.get(norm)
        until = record.get("unhealthy_until_ms") if isinstance(record, Mapping) else None
        if isinstance(until, (int, float)) and not isinstance(until, bool) and now_val < until:
            cooling.append(ep)
        else:
            ready.append(ep)

    def _order_partition(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
        groups: dict[int, list[dict[str, Any]]] = {}
        for item in items:
            p = _normalize_priority(item.get("priority"), 1)
            groups.setdefault(p, []).append(item)
        out: list[dict[str, Any]] = []
        for p in sorted(groups):
            group = groups[p]
            if len(group) <= 1:
                out.extend(group)
            else:
                start = fnv1a_32(sticky_key) % len(group)
                out.extend(group[start:] + group[:start])
        return out

    return _order_partition(ready) + _order_partition(cooling)


orderEndpoints = order_endpoints


def resolve_connect_timeout_ms(env: Mapping[str, str], state: Mapping[str, Any] | None = None) -> int:
    raw: Any = (env.get("MODELWARDEN_CONNECT_TIMEOUT_MS") or "").strip()
    if not raw and isinstance(state, Mapping):
        raw = state.get("connect_timeout_ms") if state.get("connect_timeout_ms") is not None else state.get("connectTimeoutMs")
    if raw is None or raw == "" or isinstance(raw, bool):
        return DEFAULT_CONNECT_TIMEOUT_MS
    try:
        num = int(float(raw))
    except (TypeError, ValueError):
        return DEFAULT_CONNECT_TIMEOUT_MS
    if num <= 0:
        return DEFAULT_CONNECT_TIMEOUT_MS
    return min(max(1, num), 60_000)


def resolve_failover_cooldown_ms(env: Mapping[str, str], state: Mapping[str, Any] | None = None) -> int:
    raw: Any = (env.get("MODELWARDEN_FAILOVER_COOLDOWN_MS") or "").strip()
    if not raw and isinstance(state, Mapping):
        raw = state.get("failover_cooldown_ms") if state.get("failover_cooldown_ms") is not None else state.get("failoverCooldownMs")
    if raw is None or raw == "" or isinstance(raw, bool):
        return DEFAULT_FAILOVER_COOLDOWN_MS
    try:
        num = int(float(raw))
    except (TypeError, ValueError):
        return DEFAULT_FAILOVER_COOLDOWN_MS
    if num <= 0:
        return DEFAULT_FAILOVER_COOLDOWN_MS
    return min(max(1, num), 3_600_000)


def load_ca_cert(spec: str | None) -> ssl.SSLContext | None:
    if not isinstance(spec, str) or not spec.strip():
        return None
    trimmed = spec.strip()
    if trimmed.startswith("-----") and "CERTIFICATE" in trimmed:
        if len(trimmed.encode("utf-8")) > CA_CERT_MAX_BYTES:
            raise HookFailure("CA certificate is too large")
        try:
            return ssl.create_default_context(cadata=trimmed)
        except ssl.SSLError as error:
            raise HookFailure(f"invalid CA certificate: {error}") from error
    path = Path(trimmed).expanduser()
    descriptor = _open_owned_file(path)
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode):
            raise HookFailure("CA certificate is not a regular file")
        if _on_windows():
            refusal = windows_descriptor_refusal(path.name, descriptor, private=False)
            if refusal is not None:
                raise HookFailure(refusal)
        else:
            if hasattr(os, "getuid") and info.st_uid not in (os.getuid(), 0):
                raise HookFailure("CA certificate is owned by another user")
            if info.st_mode & 0o022:
                raise HookFailure("CA certificate is writable by other users")
        if info.st_size > CA_CERT_MAX_BYTES:
            raise HookFailure("CA certificate is too large")
        with os.fdopen(descriptor, "rb", closefd=False) as handle:
            pem = handle.read(CA_CERT_MAX_BYTES + 1).decode("utf-8").strip()
        if not pem:
            raise HookFailure("CA certificate file is empty")
        try:
            return ssl.create_default_context(cadata=pem)
        except ssl.SSLError as error:
            raise HookFailure(f"invalid CA certificate: {error}") from error
    except UnicodeDecodeError as error:
        raise HookFailure("CA certificate is not UTF-8") from error
    finally:
        os.close(descriptor)


def _process_is_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
        return True
    except PermissionError:
        return True
    except OSError:
        return False


def _endpoint_key_spec(entry: Mapping[str, Any] | None) -> dict[str, Any] | None:
    if not isinstance(entry, Mapping):
        return None
    inline = (entry.get("apiKey") or entry.get("api_key") or "").strip() if isinstance(entry.get("apiKey") or entry.get("api_key"), str) else ""
    if inline:
        return {"kind": "inline", "value": inline}
    key_file = entry.get("apiKeyFile") or entry.get("api_key_file")
    if isinstance(key_file, str) and key_file.strip():
        return {"kind": "file", "path": key_file.strip()}
    ck = entry.get("client_key") or entry.get("clientKey")
    if isinstance(ck, Mapping):
        return dict(ck)
    return None


def _resolve_key_spec(spec: Mapping[str, Any] | None) -> str | None:
    if not isinstance(spec, Mapping):
        return None
    kind = spec.get("kind")
    if kind == "inline":
        val = spec.get("value")
        return val.strip() if isinstance(val, str) and val.strip() else None
    if kind == "file":
        path_str = spec.get("path")
        if not isinstance(path_str, str) or not path_str.strip():
            raise HookFailure("the endpoint's client key file path is empty")
        value = _owned_private_text(Path(path_str).expanduser(), MAX_KEY_BYTES, private=True).splitlines()
        first = next((line.strip() for line in value if line.strip()), "")
        if not first:
            raise HookFailure("the endpoint's client key file is empty")
        return first
    return None


def _parse_endpoints_list(
    raw_list: Any,
    *,
    sticky: bool = False,
    global_ca: str | None = None,
    global_key_spec: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    if not isinstance(raw_list, list) or not raw_list:
        return []
    seen: set[str] = set()
    out: list[dict[str, Any]] = []
    for item in raw_list:
        if not isinstance(item, Mapping):
            continue
        raw_url = item.get("base_url") if isinstance(item.get("base_url"), str) else item.get("baseUrl")
        if not isinstance(raw_url, str) or not raw_url.strip():
            continue
        if not inspect_destination(raw_url)["comparable"]:
            continue
        norm = normalize_base_url(raw_url)
        if norm in seen:
            continue
        seen.add(norm)
        default_priority = 1 if sticky else len(out) + 1
        priority = _normalize_priority(item.get("priority"), default_priority)
        ca_raw = item.get("ca_cert_path") or item.get("caCert") or item.get("ca_cert") or item.get("caCertPath")
        ca_cert = ca_raw.strip() if isinstance(ca_raw, str) and ca_raw.strip() else global_ca
        ep_explicit_key = _endpoint_key_spec(item)
        key_spec = ep_explicit_key or global_key_spec
        out.append(
            {
                "base_url": norm,
                "priority": priority,
                "ca_cert": ca_cert,
                "key_spec": key_spec,
                "explicit_key_spec": ep_explicit_key is not None,
            }
        )
    return out


def read_discovery(env: Mapping[str, str]) -> dict[str, Any]:
    path = discovery_file_path(env)
    if path is None:
        return {}
    try:
        doc = json.loads(_owned_private_text(path, MAX_STATE_BYTES, private=False))
    except (HookFailure, ValueError, OSError):
        return {}
    if not isinstance(doc, dict) or doc.get("version") != 1:
        return {}
    top_ca_raw = doc.get("ca_cert_path") or doc.get("caCert")
    top_ca = top_ca_raw.strip() if isinstance(top_ca_raw, str) and top_ca_raw.strip() else None
    top_key = doc.get("client_key") if isinstance(doc.get("client_key"), dict) else None
    endpoints = _parse_endpoints_list(doc.get("endpoints"), global_ca=top_ca, global_key_spec=top_key)
    if endpoints:
        pid = doc.get("pid")
        if pid is not None:
            if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 0:
                return {}
            if len(endpoints) == 1 and not _process_is_alive(pid):
                return {}
        elif len(endpoints) == 1:
            return {}
        return {"base_url": endpoints[0]["base_url"], "endpoints": endpoints, "ca_cert": top_ca, "client_key": top_key}
    base_url = doc.get("base_url")
    pid = doc.get("pid")
    if (
        not isinstance(base_url, str)
        or not inspect_destination(base_url)["comparable"]
        or not isinstance(pid, int)
        or isinstance(pid, bool)
        or pid <= 0
        or not _process_is_alive(pid)
    ):
        return {}
    norm = normalize_base_url(base_url)
    return {
        "base_url": norm,
        "endpoints": [{"base_url": norm, "priority": 1, "ca_cert": top_ca, "key_spec": top_key}],
        "ca_cert": top_ca,
        "client_key": top_key,
    }


def _read_settings_file(env: Mapping[str, str]) -> dict[str, Any] | None:
    raw_path = (env.get("MODELWARDEN_SETTINGS_FILE") or "").strip()
    if not raw_path:
        return None
    try:
        doc = json.loads(_owned_private_text(Path(raw_path).expanduser(), MAX_STATE_BYTES, private=False))
        return doc if isinstance(doc, dict) else None
    except (HookFailure, ValueError, OSError):
        return None


def load_state(env: Mapping[str, str]) -> dict[str, Any] | None:
    """The hooks-mode state the controller wrote, or None when hooks mode is not enabled."""
    home = codex_home(env)
    path = home / "modelwarden" / "hooks.json"
    try:
        os.lstat(path)
    except FileNotFoundError:
        if _codex_hooks_installed_in_config(home):
            raise HookFailure("the hooks-mode state file is missing while Codex hooks are enabled")
        return None
    except OSError as error:
        raise HookFailure("the hooks-mode state is unreadable") from error
    try:
        state = json.loads(_owned_private_text(path, MAX_STATE_BYTES, private=False))
    except ValueError as error:
        raise HookFailure("the hooks-mode state is not valid JSON") from error
    if not isinstance(state, dict) or state.get("schema_version") != 1 or state.get("mode") not in ("hooks", "both"):
        raise HookFailure("the hooks-mode state is invalid")

    settings_file_doc = _read_settings_file(env)
    env_lb = (env.get("MODELWARDEN_LOAD_BALANCE") or "").strip().lower()
    state_lb_raw = state.get("load_balance") or state.get("loadBalance") or ""
    state_lb = state_lb_raw.strip().lower() if isinstance(state_lb_raw, str) else ""
    sticky_env = env_lb == "sticky"
    sticky_state = (env_lb or state_lb) == "sticky"

    ca_candidates = (
        env.get("MODELWARDEN_CA_CERT"),
        env.get("MODELWARDEN_CA_CERT_PATH"),
        settings_file_doc.get("ca_cert_path") if settings_file_doc else None,
        settings_file_doc.get("caCert") if settings_file_doc else None,
        state.get("ca_cert_path"),
        state.get("caCert"),
    )
    global_ca = next((val.strip() for val in ca_candidates if isinstance(val, str) and val.strip()), None)
    state_global_key = _endpoint_key_spec(state)
    settings_global_key = _endpoint_key_spec(settings_file_doc) if settings_file_doc else None

    explicit_url = (env.get("MODELWARDEN_URL") or env.get("MODELWARDEN_BASE_URL") or "").strip()
    explicit_urls_raw = (env.get("MODELWARDEN_URLS") or "").strip()
    endpoints: list[dict[str, Any]] = []

    if explicit_url:
        if not inspect_destination(explicit_url)["comparable"]:
            raise HookFailure("the hooks-mode proxy address is invalid")
        endpoints = [{"base_url": normalize_base_url(explicit_url), "priority": 1, "ca_cert": global_ca, "key_spec": None}]
    elif explicit_urls_raw:
        seen: set[str] = set()
        for raw_piece in explicit_urls_raw.split(","):
            piece = raw_piece.strip()
            if not piece:
                continue
            if not inspect_destination(piece)["comparable"]:
                raise HookFailure("the hooks-mode proxy address is invalid")
            norm = normalize_base_url(piece)
            if norm in seen:
                continue
            seen.add(norm)
            priority = 1 if sticky_env else len(endpoints) + 1
            endpoints.append({"base_url": norm, "priority": priority, "ca_cert": global_ca, "key_spec": None})
        if not endpoints:
            raise HookFailure("the hooks-mode state has no proxy address")
    else:
        if settings_file_doc and isinstance(settings_file_doc.get("endpoints"), list):
            sf_lb_raw = settings_file_doc.get("load_balance") or settings_file_doc.get("loadBalance") or ""
            sf_lb = sf_lb_raw.strip().lower() if isinstance(sf_lb_raw, str) else ""
            endpoints = _parse_endpoints_list(
                settings_file_doc.get("endpoints"),
                sticky=(env_lb or sf_lb) == "sticky",
                global_ca=global_ca,
                global_key_spec=settings_global_key or state_global_key,
            )
        if not endpoints and isinstance(state.get("endpoints"), list):
            endpoints = _parse_endpoints_list(
                state.get("endpoints"),
                sticky=sticky_state,
                global_ca=global_ca,
                global_key_spec=state_global_key,
            )
        if not endpoints:
            discovery = read_discovery(env)
            state_base_raw = state.get("base_url")
            if isinstance(state_base_raw, str) and state_base_raw.strip():
                if not inspect_destination(state_base_raw)["comparable"]:
                    raise HookFailure("the hooks-mode proxy address is invalid")
                norm_state_base = normalize_base_url(state_base_raw)
                disc_eps = discovery.get("endpoints") or []
                if len(disc_eps) >= 2 and any(ep["base_url"] == norm_state_base for ep in disc_eps):
                    endpoints = [
                        {
                            "base_url": ep["base_url"],
                            "priority": ep["priority"],
                            "ca_cert": ep.get("ca_cert") or global_ca,
                            "key_spec": ep.get("key_spec") or state_global_key,
                            "explicit_key_spec": bool(ep.get("explicit_key_spec")),
                        }
                        for ep in disc_eps
                    ]
                else:
                    endpoints = [{"base_url": norm_state_base, "priority": 1, "ca_cert": global_ca, "key_spec": state_global_key, "explicit_key_spec": False}]
            elif discovery.get("endpoints"):
                endpoints = [
                    {
                        "base_url": ep["base_url"],
                        "priority": ep["priority"],
                        "ca_cert": ep.get("ca_cert") or global_ca,
                        "key_spec": ep.get("key_spec") or state_global_key,
                        "explicit_key_spec": bool(ep.get("explicit_key_spec")),
                    }
                    for ep in discovery["endpoints"]
                ]
            else:
                raise HookFailure("the hooks-mode state has no proxy address")

    state["endpoints"] = endpoints
    state["base_url"] = endpoints[0]["base_url"]
    state["connect_timeout_ms"] = resolve_connect_timeout_ms(env, settings_file_doc or state)
    state["failover_cooldown_ms"] = resolve_failover_cooldown_ms(env, settings_file_doc or state)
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


# The proxy sends T (``hook_budget_ms``) with every verdict (plan
# hook-deadline-follows-timeout-020). Each PreToolUse is a new process, so the session's
# latest T is kept in $CODEX_HOME/modelwarden/hook-budget/<sha256(session)[:32]>.json, 0600
# in a 0700 directory. A kept T can only lengthen the wait. Reading or writing it never
# changes a verdict.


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
        if _on_windows():  # D6: the folder's owner and DACL, opened without following a reparse point
            if windows_directory_refusal(path.parent, private=True) is not None:
                return False
        else:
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


OUTPUT_REDACTION_DIR = "output-redaction"
OUTPUT_REDACTION_FILE_MAX_BYTES = 1024
OUTPUT_REDACTION_MAX_BYTES = 512 * 1024
OUTPUT_REDACTION_TIMEOUT_SECONDS = 5.0


def _canonical_redaction_origin(value: Any) -> str | None:
    if not isinstance(value, str) or not value.strip():
        return None
    info = inspect_destination(value)
    origin = info.get("origin")
    return origin if info.get("parsed") and isinstance(origin, str) and origin else None


def normalize_output_redaction(value: Any) -> dict[str, Any] | None:
    if not isinstance(value, dict):
        return None
    mode = value.get("mode")
    if mode not in ("redact", "block"):
        return None
    fail_policy = "fail_closed" if value.get("fail_policy") == "fail_closed" else "fail_open"
    result: dict[str, Any] = {
        "mode": mode,
        "fail_policy": fail_policy,
        "codex_block_on_secret_leak": value.get("codex_block_on_secret_leak") is True,
    }
    if "origin" in value and value.get("origin") is not None:
        origin = _canonical_redaction_origin(value.get("origin"))
        if origin is None:
            return None
        result["origin"] = origin
    return result


def output_redaction_file(env: Mapping[str, str], session_id: Any) -> Path | None:
    if not isinstance(session_id, str) or not session_id:
        return None
    try:
        root = codex_home(env) / "modelwarden" / OUTPUT_REDACTION_DIR
    except HookFailure:
        return None
    return root / f"{hashlib.sha256(session_id.encode('utf-8')).hexdigest()[:32]}.json"


def read_output_redaction_state(env: Mapping[str, str], session_id: Any) -> tuple[str, dict[str, Any] | None]:
    path = output_redaction_file(env, session_id)
    if path is None:
        return "absent", None
    try:
        os.lstat(path)
    except FileNotFoundError:
        return "absent", None
    except OSError:
        return "error", None
    try:
        document = json.loads(_owned_private_text(path, OUTPUT_REDACTION_FILE_MAX_BYTES, private=True))
    except (HookFailure, ValueError, RecursionError):
        return "error", None
    parsed = normalize_output_redaction(document)
    if parsed is None:
        return "error", None
    return "present", parsed


def read_output_redaction(env: Mapping[str, str], session_id: Any) -> dict[str, Any] | None:
    state, policy = read_output_redaction_state(env, session_id)
    return policy if state == "present" else None


def write_output_redaction(env: Mapping[str, str], session_id: Any, value: Any, now: float | None = None) -> bool:
    path = output_redaction_file(env, session_id)
    if path is None:
        return False
    normalized = normalize_output_redaction(value)
    if normalized is None:
        try:
            path.unlink(missing_ok=True)
        except OSError:
            return False
        return True
    if read_output_redaction(env, session_id) == normalized:
        return True
    now = time.time() if now is None else now
    temporary = path.parent / f".tmp-{os.getpid()}-{int(now * 1000)}-{os.urandom(4).hex()}"
    try:
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        if _on_windows():
            if windows_directory_refusal(path.parent, private=True) is not None:
                return False
        else:
            info = os.lstat(path.parent)
            if not stat.S_ISDIR(info.st_mode):
                return False
            if hasattr(os, "getuid") and (info.st_uid != os.getuid() or info.st_mode & 0o077):
                return False
        descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            handle.write(json.dumps(normalized))
        os.replace(temporary, path)
        return True
    except OSError:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        return False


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


def client_key(env: Mapping[str, str], *, endpoint: Mapping[str, Any] | None = None) -> str | None:
    if isinstance(endpoint, Mapping):
        ep_spec = endpoint.get("key_spec")
        if ep_spec is not None and endpoint.get("explicit_key_spec", True):
            ep_key = _resolve_key_spec(ep_spec)
            if ep_key:
                return ep_key
    explicit = (env.get("MODELWARDEN_CLIENT_API_KEY") or "").strip()
    if explicit:
        return explicit
    if isinstance(endpoint, Mapping):
        ep_key = _resolve_key_spec(endpoint.get("key_spec"))
        if ep_key:
            return ep_key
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


CORRELATION_HEADER_MAX_CHARS = 128
_CORRELATION_ENV_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,127}\Z")
_CORRELATION_SECRET_ENV_NAME = re.compile(
    r"(?:^|_)(?:API_?KEYS?|KEYS?|SECRETS?|TOKENS?|PASSWORDS?|PASSWD|PRIVATE_?KEYS?|CREDENTIALS?|AUTH|COOKIES?|BEARERS?)(?:$|_)",
    re.IGNORECASE,
)
_CORRELATION_NUMERIC_PID = re.compile(r"^[1-9][0-9]{0,15}\Z")
_CORRELATION_CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f-\x9f]+")
_CORRELATION_NON_ASCII = re.compile(r"[^\x20-\x7e]+")
CORRELATION_SPECS: tuple[tuple[str, str, str, bool], ...] = (
    ("terminal_id", "MODELWARDEN_TERMINAL_ID", "X-ModelWarden-Terminal-Id", False),
    ("terminal_generation", "MODELWARDEN_TERMINAL_GENERATION", "X-ModelWarden-Terminal-Generation", False),
    ("run_id", "MODELWARDEN_RUN_ID", "X-ModelWarden-Run-Id", False),
    ("agent_label", "MODELWARDEN_AGENT_LABEL", "X-ModelWarden-Agent-Label", False),
    ("client_pid", "MODELWARDEN_CLIENT_PID", "X-ModelWarden-Client-Pid", True),
    ("tty_dev", "MODELWARDEN_TTY_DEV", "X-ModelWarden-Tty-Dev", False),
)

SOFT_RESTART_MAX_ELAPSED_MS = 2_500
SOFT_RESTART_DEFAULT_DELAYS_MS: tuple[int, ...] = (150, 300, 600, 900)
_FALLBACK_PID_UNSET = object()


def sanitize_correlation_value(raw: Any, max_len: int = CORRELATION_HEADER_MAX_CHARS) -> str:
    if not isinstance(raw, str):
        return ""
    cleaned = _CORRELATION_NON_ASCII.sub("", _CORRELATION_CONTROL_CHARS.sub("", raw)).strip()
    return cleaned[:max_len].strip() if len(cleaned) > max_len else cleaned


def sanitize_env_context_map(raw: Any) -> dict[str, str]:
    if not isinstance(raw, Mapping):
        return {}
    result: dict[str, str] = {}
    for field, _env_var, _header, _is_pid in CORRELATION_SPECS:
        mapped = raw.get(field)
        if isinstance(mapped, str) and _CORRELATION_ENV_NAME.match(mapped) and not _CORRELATION_SECRET_ENV_NAME.search(mapped):
            result[field] = mapped
    return result


def discovery_file_path(env: Mapping[str, str]) -> Path | None:
    explicit = (env.get("MODELWARDEN_DISCOVERY_FILE") or "").strip()
    if explicit:
        explicit_path = Path(explicit).expanduser()
        return explicit_path if _is_trusted_explicit_discovery_path(explicit_path) else None
    directory = session_mode_dir(env)
    return directory / "client.json" if directory is not None else None


def read_env_context_map(env: Mapping[str, str], state: Mapping[str, Any] | None = None) -> dict[str, str]:
    merged: dict[str, str] = {}
    if isinstance(state, Mapping):
        merged.update(sanitize_env_context_map(state.get("env_context_map")))
    path = discovery_file_path(env)
    if path is not None:
        try:
            document = json.loads(_owned_private_text(path, MAX_STATE_BYTES, private=False))
            if isinstance(document, dict) and (document.get("version") is None or document.get("version") == 1):
                merged.update(sanitize_env_context_map(document.get("env_context_map")))
        except (HookFailure, ValueError, OSError):
            pass
    return merged


def correlation_headers(
    env: Mapping[str, str],
    *,
    env_context_map: Mapping[str, Any] | None = None,
    state: Mapping[str, Any] | None = None,
    fallback_pid: Any = _FALLBACK_PID_UNSET,
) -> dict[str, str]:
    mapping = (
        sanitize_env_context_map(env_context_map)
        if env_context_map is not None
        else read_env_context_map(env, state)
    )
    if fallback_pid is _FALLBACK_PID_UNSET:
        parent = os.getppid() if hasattr(os, "getppid") else 0
        default_pid: int | None = parent if isinstance(parent, int) and parent > 0 else os.getpid()
    else:
        default_pid = fallback_pid if isinstance(fallback_pid, int) and not isinstance(fallback_pid, bool) and fallback_pid > 0 else None
    headers: dict[str, str] = {}
    for field, env_var, header_name, is_pid in CORRELATION_SPECS:
        direct = sanitize_correlation_value(env.get(env_var))
        mapped_name = mapping.get(field)
        mapped = sanitize_correlation_value(env.get(mapped_name)) if mapped_name else ""
        if is_pid:
            value = ""
            if _CORRELATION_NUMERIC_PID.match(direct):
                value = direct
            elif _CORRELATION_NUMERIC_PID.match(mapped):
                value = mapped
            elif default_pid is not None and default_pid > 0:
                value = str(default_pid)
            if value:
                headers[header_name] = value
        else:
            value = direct or mapped
            if value:
                headers[header_name] = value
    return headers


def resolve_soft_restart_retry_config(
    retry_ms: Any = None,
    env: Mapping[str, str] | None = None,
) -> tuple[int, tuple[int, ...]]:
    raw = retry_ms if retry_ms is not None else ((env.get("MODELWARDEN_SOFT_RESTART_RETRY_MS") or "").strip() if env else "")
    if raw is None or raw == "":
        return SOFT_RESTART_MAX_ELAPSED_MS, SOFT_RESTART_DEFAULT_DELAYS_MS
    if isinstance(raw, (list, tuple)):
        parsed = tuple(
            min(SOFT_RESTART_MAX_ELAPSED_MS, max(0, int(item)))
            for item in raw
            if isinstance(item, (int, float)) and not isinstance(item, bool) and item >= 0
        )
        return SOFT_RESTART_MAX_ELAPSED_MS, parsed
    if isinstance(raw, str) and "," in raw:
        parts = [part.strip() for part in raw.split(",") if part.strip()]
        if parts and all(part.isdigit() for part in parts):
            return SOFT_RESTART_MAX_ELAPSED_MS, tuple(min(SOFT_RESTART_MAX_ELAPSED_MS, int(part)) for part in parts)
        return SOFT_RESTART_MAX_ELAPSED_MS, SOFT_RESTART_DEFAULT_DELAYS_MS
    try:
        numeric = float(raw)
    except (TypeError, ValueError):
        return SOFT_RESTART_MAX_ELAPSED_MS, SOFT_RESTART_DEFAULT_DELAYS_MS
    if numeric < 0 or numeric != numeric:  # NaN check
        return SOFT_RESTART_MAX_ELAPSED_MS, SOFT_RESTART_DEFAULT_DELAYS_MS
    budget = min(SOFT_RESTART_MAX_ELAPSED_MS, int(numeric))
    if budget == 0:
        return 0, ()
    if budget == SOFT_RESTART_MAX_ELAPSED_MS:
        return SOFT_RESTART_MAX_ELAPSED_MS, SOFT_RESTART_DEFAULT_DELAYS_MS
    delays = tuple(max(1, (delay * budget) // SOFT_RESTART_MAX_ELAPSED_MS) for delay in SOFT_RESTART_DEFAULT_DELAYS_MS)
    return budget, delays


def is_soft_restart_retryable_error(error: BaseException, *, response_received: bool = False) -> bool:
    if response_received:
        return False
    return isinstance(error, (ConnectionRefusedError, ConnectionResetError, http.client.RemoteDisconnected))


def describe_network_error(error: BaseException) -> str:
    text = str(error).strip() or type(error).__name__
    return bounded(text, 200)


def with_soft_restart_retry(
    attempt_fn: Any,
    *,
    deadline: float | None = None,
    retry_ms: Any = None,
    env: Mapping[str, str] | None = None,
    monotonic: Any = time.monotonic,
    sleep: Any = time.sleep,
) -> Any:
    max_elapsed_ms, delays_ms = resolve_soft_restart_retry_config(retry_ms, env)
    retry_deadline = monotonic() + (max_elapsed_ms / 1000.0)
    attempt = 0
    while True:
        attempt_state: dict[str, bool] = {"response_received": False}
        try:
            return attempt_fn(attempt, attempt_state)
        except Exception as error:  # noqa: BLE001
            if (
                not is_soft_restart_retryable_error(error, response_received=attempt_state.get("response_received", False))
                or attempt >= len(delays_ms)
            ):
                raise
            hard_stop = min(retry_deadline, deadline) if deadline is not None else retry_deadline
            remaining = hard_stop - monotonic()
            if remaining <= 0:
                raise
            delay = min(delays_ms[attempt] / 1000.0, remaining)
            if delay > 0:
                sleep(delay)
            if deadline is not None and monotonic() >= deadline:
                raise
            attempt += 1


_FAILOVER_ERRNOS = frozenset(
    code
    for code in (
        getattr(errno, "ECONNREFUSED", None),
        getattr(errno, "EHOSTUNREACH", None),
        getattr(errno, "ENETUNREACH", None),
        getattr(errno, "ETIMEDOUT", None),
        getattr(errno, "ECONNRESET", None),
        getattr(errno, "ECONNABORTED", None),
    )
    if code is not None
)


def is_failover_eligible_error(error: BaseException, *, response_received: bool = False) -> bool:
    if response_received or isinstance(error, HookFailure):
        return False
    if isinstance(
        error,
        (
            ConnectionRefusedError,
            ConnectionResetError,
            ConnectionAbortedError,
            TimeoutError,
            socket.timeout,
            http.client.RemoteDisconnected,
        ),
    ):
        return True
    if isinstance(error, OSError) and error.errno in _FAILOVER_ERRNOS:
        return True
    return False


def _has_valid_modelwarden_body(body: bytes) -> bool:
    if not body:
        return False
    try:
        parsed = json.loads(body.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return False
    if not isinstance(parsed, dict):
        return False
    if parsed.get("decision") in ("allow", "deny", "ask", "none"):
        return True
    if parsed.get("answer") in ("allow", "deny", "wait", "queued"):
        return True
    if isinstance(parsed.get("ok"), bool):
        return True
    return False


def is_failover_eligible_response(status: int, body: bytes) -> bool:
    if status not in (502, 503, 504):
        return False
    return not _has_valid_modelwarden_body(body)


def _open_http_connection(
    base_url: str,
    timeout: float,
    *,
    connect_timeout: float | None = None,
    ca_cert: str | None = None,
) -> tuple[http.client.HTTPConnection, str]:
    if not inspect_destination(base_url)["comparable"]:
        raise HookFailure("the hooks-mode proxy address is invalid")
    target = urlsplit(base_url)
    if target.scheme == "http" and not _is_strict_loopback_host(target.hostname or ""):
        raise HookFailure("refusing plaintext non-loopback HTTP proxy address; use https://")
    effective_connect = min(connect_timeout, timeout) if connect_timeout is not None and connect_timeout > 0 else timeout
    if target.scheme == "https":
        ssl_context = load_ca_cert(ca_cert)
        connection: http.client.HTTPConnection = http.client.HTTPSConnection(
            target.hostname, target.port, timeout=effective_connect, context=ssl_context
        )
    else:
        connection = http.client.HTTPConnection(target.hostname, target.port, timeout=effective_connect)
    try:
        connection.connect()
        if connection.sock is not None:
            connection.sock.settimeout(timeout)
    except BaseException:
        connection.close()
        raise
    return connection, target.path.rstrip("/")


def post_json(
    base_url: str,
    path: str,
    body: Mapping[str, Any],
    key: str | None,
    timeout: float,
    extra_headers: Mapping[str, str] | None = None,
    _state: dict[str, bool] | None = None,
    *,
    connect_timeout: float | None = None,
    ca_cert: str | None = None,
    max_response_bytes: int = MAX_RESPONSE_BYTES,
) -> tuple[int, bytes]:
    """One HTTP request with a fast connect timeout and full response deadline. Returns (status, body)."""
    connection, prefix = _open_http_connection(base_url, timeout, connect_timeout=connect_timeout, ca_cert=ca_cert)
    try:
        payload = json.dumps(body, ensure_ascii=True).encode("ascii")
        headers: dict[str, str] = {}
        if isinstance(extra_headers, Mapping):
            for name, value in extra_headers.items():
                if isinstance(name, str) and isinstance(value, str) and value:
                    headers[name] = value
        headers["Content-Type"] = "application/json"
        headers["Accept"] = "application/json"
        headers["Content-Length"] = str(len(payload))
        if key:
            headers["Authorization"] = f"Bearer {key}"
        connection.request("POST", f"{prefix}{path}", body=payload, headers=headers)
        response = connection.getresponse()
        if _state is not None:
            _state["response_received"] = True
        limit = max_response_bytes if isinstance(max_response_bytes, int) and max_response_bytes > 0 else MAX_RESPONSE_BYTES
        data = response.read(limit + 1)
        if len(data) > limit:
            raise HookFailure("the proxy's answer was too large")
        return response.status, data
    finally:
        connection.close()


def _state_endpoints(state: Mapping[str, Any]) -> list[dict[str, Any]]:
    raw = state.get("endpoints")
    if isinstance(raw, list) and raw:
        return [ep for ep in raw if isinstance(ep, dict) and isinstance(ep.get("base_url"), str)]
    return [{"base_url": state["base_url"], "priority": 1, "ca_cert": state.get("ca_cert_path") or state.get("caCert"), "key_spec": None}]


def request_with_failover(
    state: Mapping[str, Any],
    env: Mapping[str, str],
    method: str,
    path: str,
    *,
    body: Mapping[str, Any] | None = None,
    build_body: Any = None,
    session_id: str | None = None,
    timeout: float | None = None,
    deadline: float | None = None,
    extra_headers: Mapping[str, str] | None = None,
    retry_ms: Any = None,
    soft_restart_retry: bool = False,
    with_auth: bool = True,
    max_response_bytes: int = MAX_RESPONSE_BYTES,
    filter_endpoint: Any = None,
) -> tuple[int, bytes, dict[str, Any]]:
    endpoints = _state_endpoints(state)
    if callable(filter_endpoint):
        endpoints = [ep for ep in endpoints if filter_endpoint(ep)]
        if not endpoints:
            raise HookFailure("no eligible ModelWarden endpoint matches the bound policy origin")
    connect_timeout_s = resolve_connect_timeout_ms(env, state) / 1000.0
    cooldown_ms = resolve_failover_cooldown_ms(env, state)

    def _remaining() -> float:
        if deadline is not None:
            return max(0.5, deadline - time.monotonic()) + 2.0
        return float(timeout if timeout is not None else DEFAULT_TIMEOUT_SECONDS)

    def _call_one(ep: dict[str, Any], attempt_state: dict[str, bool]) -> tuple[int, bytes]:
        key = client_key(env, endpoint=ep) if with_auth else None
        req_timeout = _remaining()
        if method == "GET":
            return get_json(
                ep["base_url"],
                path,
                key,
                req_timeout,
                _state=attempt_state,
                connect_timeout=connect_timeout_s,
                ca_cert=ep.get("ca_cert"),
            )
        req_body = build_body(deadline) if build_body is not None else (body if body is not None else {})
        return post_json(
            ep["base_url"],
            path,
            req_body,
            key,
            req_timeout,
            extra_headers=extra_headers,
            _state=attempt_state,
            connect_timeout=connect_timeout_s,
            ca_cert=ep.get("ca_cert"),
            max_response_bytes=max_response_bytes,
        )

    if len(endpoints) <= 1:
        ep = endpoints[0]
        if soft_restart_retry:
            status, data = with_soft_restart_retry(
                lambda _idx, st: _call_one(ep, st),
                deadline=deadline,
                retry_ms=retry_ms,
                env=env,
            )
        else:
            status, data = _call_one(ep, {"response_received": False})
        return status, data, ep

    health = read_endpoint_health(env)
    ordered = order_endpoints(endpoints, session_id=session_id, health_state=health, now_ms=int(time.time() * 1000))
    last_error: BaseException | None = None
    last_response: tuple[int, bytes, dict[str, Any]] | None = None

    for candidate in ordered:
        attempt_state: dict[str, bool] = {"response_received": False}
        try:
            status, data = _call_one(candidate, attempt_state)
        except Exception as error:  # noqa: BLE001
            if is_failover_eligible_error(error, response_received=attempt_state.get("response_received", False)):
                mark_endpoint_unhealthy(candidate["base_url"], env, cooldown_ms=cooldown_ms)
                last_error = error
                continue
            raise
        if is_failover_eligible_response(status, data):
            mark_endpoint_unhealthy(candidate["base_url"], env, cooldown_ms=cooldown_ms)
            last_response = (status, data, candidate)
            continue
        if status == 200 or _has_valid_modelwarden_body(data):
            clear_endpoint_unhealthy(candidate["base_url"], env)
        return status, data, candidate

    if last_response is not None:
        return last_response
    if last_error is not None:
        raise last_error
    raise HookFailure("no ModelWarden endpoints available")


# --- Session modes (plan session-modes.md rev 4) ---------------------------------
# The owner switches one Codex session with a typed `modelwarden: audit|heuristics-only|
# offline|on [time]` line (heuristics-only: owner 2026-10-19). The UserPromptSubmit hook reports it to the proxy and blocks the
# prompt. In Offline mode every hook acts as if ModelWarden were not installed:
# it reads the proxy's signed ledger beside client.json and asks nothing.

SESSION_MODE_LINE = re.compile(
    r"^\s*(?:modelwarden\s*:\s*|[/$]modelwarden-codex:(?:modelwarden-)?|[/$]modelwarden(?:-|\s+))(heuristics[-_]only|audit|offline|on|status)\b\s*(\S.*)?$",
    re.IGNORECASE | re.DOTALL,
)
SESSION_JUDGE_LINE = re.compile(
    r"^\s*(?:modelwarden\s*:\s*|[/$]modelwarden-codex:(?:modelwarden-)?|[/$]modelwarden(?:-|\s+))append[-_]extra[-_]judge[-_]instructions(?:\s+(.*))?\s*$",
    re.IGNORECASE | re.DOTALL,
)
SESSION_JUDGE_USAGE = (
    "ModelWarden: usage: /modelwarden-append-extra-judge-instructions [instructions | + more instructions | add more instructions | show | clear]. Nothing changed."
)
SESSION_MODE_TIMEOUT_SECONDS = 5.0
SESSION_START_TIMEOUT_SECONDS = 3.0
SESSION_MODE_DEFAULT_SECS = 7_200
SESSION_MODE_MIN_SECS = 60
SESSION_MODE_MAX_SECS = 31_536_000_000
SESSION_MODE_UNIT_SECS = {"m": 60, "h": 3_600, "d": 86_400, "w": 604_800, "y": 31_536_000}
SESSION_MODE_MESSAGE_PREFIX = "mw-session-mode-v1"
MAX_LEDGER_BYTES = 64 * 1024


def _canonical_discovery_dir(env: Mapping[str, str]) -> Path | None:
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


def _is_trusted_explicit_discovery_path(explicit_path: Path) -> bool:
    """Validate an explicit MODELWARDEN_DISCOVERY_FILE path (H7-01 / H38-01).

    Requires an absolute path without '..' traversal segments. On POSIX, checks
    the file (when present), its parent directory, and all ancestor directories
    with os.lstat to reject symlinks, foreign owners, and group/world-writable
    directories (allowing root/owner sticky ancestors such as /tmp).
    """
    if not explicit_path.is_absolute() or ".." in explicit_path.parts:
        return False
    if os.name != "posix":
        return True
    euid = os.geteuid()
    try:
        target_stat = os.lstat(explicit_path)
    except FileNotFoundError:
        target_stat = None
    except OSError:
        return False
    if target_stat is not None:
        if stat.S_ISLNK(target_stat.st_mode):
            return False
        if target_stat.st_uid != euid or (target_stat.st_mode & 0o022) != 0:
            return False

    parent = explicit_path.parent
    try:
        parent_stat = os.lstat(parent)
    except OSError:
        return False
    if stat.S_ISLNK(parent_stat.st_mode) or not stat.S_ISDIR(parent_stat.st_mode):
        return False
    if parent_stat.st_uid != euid or (parent_stat.st_mode & 0o022) != 0:
        return False

    for ancestor in parent.parents:
        try:
            anc_stat = os.lstat(ancestor)
        except OSError:
            return False
        if stat.S_ISLNK(anc_stat.st_mode) or not stat.S_ISDIR(anc_stat.st_mode):
            return False
        if anc_stat.st_uid not in (0, euid):
            return False
        if (anc_stat.st_mode & 0o022) != 0 and not (anc_stat.st_mode & stat.S_ISVTX):
            return False
    return True


def session_mode_dir(env: Mapping[str, str]) -> Path | None:
    """The directory of the proxy's session-mode ledger (R8-1 / H38-01).

    When MODELWARDEN_DISCOVERY_FILE is set, accept its parent directory only if
    the path is absolute, contains no '..' traversal segments, and passes POSIX
    non-symlink, owner, and non-group/world-writable directory checks.
    """
    canonical = _canonical_discovery_dir(env)
    explicit = (env.get("MODELWARDEN_DISCOVERY_FILE") or "").strip()
    if not explicit:
        return canonical
    explicit_path = Path(explicit).expanduser()
    if not _is_trusted_explicit_discovery_path(explicit_path):
        return None
    return explicit_path.parent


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


_LOCAL_SELF_STATE_RE = re.compile(
    r"(?:session-mode-local|session-modes\.json|session-mode-policy\.json|session-mode\.key|"
    r"self-protection-state\.json|dashboard-auth|standing-grants|session-judge-instructions\.json|"
    r"/v1/hooks/session-|/admin/json_api/session-modes|"
    r"\b(?:mw-proxy|modelwarden)\s+(?:session|approve|deny|--move-discovery-pin)\b)",
    re.IGNORECASE,
)


def _touches_protected_self_state(tool_input: Any) -> bool:
    if tool_input is None:
        return False
    try:
        text = tool_input if isinstance(tool_input, str) else json.dumps(tool_input)
        return isinstance(text, str) and bool(_LOCAL_SELF_STATE_RE.search(text))
    except Exception:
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
    if re.fullmatch(r"forever|indefinite|indefinitely|permanent|unlimited", raw, re.IGNORECASE):
        return SESSION_MODE_MAX_SECS, None
    match = re.fullmatch(
        r"([0-9]+)\s*(m|min|mins|minute|minutes|h|hr|hrs|hour|hours|d|day|days|w|wk|wks|week|weeks|y|yr|yrs|year|years)",
        raw,
        re.IGNORECASE,
    )
    if not match:
        return None, f'"{raw[:40]}" is not a duration; use for example 30m, 8h, 7d or forever'
    count_str = match.group(1)
    unit_secs = SESSION_MODE_UNIT_SECS[match.group(2)[0].lower()]
    if len(count_str) > 12:
        return None, "duration is too large; use up to 1000y or forever"
    secs = int(count_str) * unit_secs
    if secs > SESSION_MODE_MAX_SECS:
        return None, "duration is too large; use up to 1000y or forever"
    if secs < SESSION_MODE_MIN_SECS:
        return None, "a mode must last at least 1 minute"
    return secs, None


def parse_judge_directive(text: str | None) -> tuple[dict[str, str] | None, str | None]:
    """Parse arguments to `/modelwarden-append-extra-judge-instructions` / `modelwarden: append-extra-judge-instructions`."""
    trimmed = (text or "").strip()
    if not trimmed or re.fullmatch(r"show", trimmed, re.IGNORECASE):
        return {"action": "get"}, None
    if re.fullmatch(r"clear|off|reset|none", trimmed, re.IGNORECASE):
        return {"action": "clear"}, None
    if re.fullmatch(r"\+|add", trimmed, re.IGNORECASE):
        return None, SESSION_JUDGE_USAGE
    add_match = re.fullmatch(r"(?:\+|add)\s+(.+)", trimmed, re.IGNORECASE | re.DOTALL)
    if add_match:
        instructions = add_match.group(1).strip()
        if not instructions:
            return None, SESSION_JUDGE_USAGE
        return {"action": "add", "instructions": instructions}, None
    return {"action": "set", "instructions": trimmed}, None


LIVE_PROMPT_HTTP_TIMEOUT_SECONDS = 1.5
LIVE_PROMPT_MAX_BYTES = 16 * 1024


def _should_send_live_prompt(env: Mapping[str, str]) -> bool:
    no_ctx = (env.get("MODELWARDEN_NO_CONTEXT") or "").strip().lower()
    if no_ctx in {"1", "true", "yes", "on"}:
        return False
    flag = (env.get("MODELWARDEN_LIVE_PROMPT") or "").strip().lower()
    if flag in {"0", "false", "no", "off"}:
        return False
    if flag in {"1", "true", "yes", "on"}:
        return True
    path = discovery_file_path(env)
    if path is None:
        return False
    try:
        doc = json.loads(_owned_private_text(path, MAX_STATE_BYTES, private=False))
        return isinstance(doc, dict) and doc.get("version") == 1 and doc.get("live_prompt_ping") is True
    except (HookFailure, ValueError, OSError):
        return False


def _truncate_utf8_bytes(text: str, max_bytes: int = LIVE_PROMPT_MAX_BYTES) -> str:
    encoded = text.encode("utf-8")
    if len(encoded) <= max_bytes:
        return text
    return encoded[:max_bytes].decode("utf-8", errors="ignore")


def _send_live_prompt_best_effort(data: Mapping[str, Any], prompt_text: str, env: Mapping[str, str]) -> None:
    try:
        if data.get("agent_id") or data.get("agent_type"):
            return
        session_id = data.get("session_id")
        if not isinstance(session_id, str) or not session_id.strip() or not prompt_text.strip():
            return
        if not _should_send_live_prompt(env):
            return
        if offline_mode("codex", session_id, env):
            return
        state = load_state(env)
        if state is None:
            return
        body: dict[str, Any] = {
            "client": "codex",
            "session_id": session_id.strip(),
            "prompt": _truncate_utf8_bytes(prompt_text),
        }
        cwd = data.get("cwd")
        if isinstance(cwd, str) and cwd.strip():
            body["cwd"] = cwd.strip()
        request_with_failover(
            state,
            env,
            "POST",
            "/v1/hooks/live-prompt",
            body=body,
            session_id=session_id.strip(),
            timeout=LIVE_PROMPT_HTTP_TIMEOUT_SECONDS,
            extra_headers=correlation_headers(env, state=state),
        )
    except Exception:  # noqa: BLE001
        pass


def user_prompt_submit(raw: str, env: Mapping[str, str]) -> dict[str, Any] | None:
    """UserPromptSubmit: a `modelwarden: audit|heuristics-only|offline|on [time]` or
    `modelwarden: append-extra-judge-instructions [text|+ text|show|clear]` line handles this session.
    The line is reported to the proxy and the prompt is blocked, so it never reaches the
    model; anything else passes unchanged."""
    try:
        data = json.loads(raw)
    except ValueError:
        return None
    if not isinstance(data, dict) or not isinstance(data.get("prompt"), str):
        return None
    prompt_text = data["prompt"]
    judge_match = SESSION_JUDGE_LINE.match(prompt_text)
    match = None if judge_match else SESSION_MODE_LINE.match(prompt_text)
    if not judge_match and not match:
        _send_live_prompt_best_effort(data, prompt_text, env)
        return None

    def blocked(reason: str) -> dict[str, Any]:
        return {"decision": "block", "reason": bounded(reason)}

    # A subagent's prompt is written by a model, never typed by the owner.
    if data.get("agent_id") or data.get("agent_type"):
        if judge_match:
            return blocked("ModelWarden: a subagent's prompt cannot change judge instructions; type the line in the main session.")
        return blocked("ModelWarden: a subagent's prompt cannot switch modes; type the line in the main session.")
    session_id = data.get("session_id")
    if not isinstance(session_id, str) or not session_id:
        if judge_match:
            return blocked("ModelWarden: Codex sent no session id, so judge instructions were not changed.")
        return blocked("ModelWarden: Codex sent no session id, so the mode was not changed.")
    try:
        state = load_state(env)
    except HookFailure as failure:
        if judge_match:
            return blocked(f"ModelWarden could not update judge instructions ({failure}).")
        return blocked(f"ModelWarden could not switch the mode ({failure}).")
    if state is None:
        if judge_match:
            return blocked("ModelWarden hooks mode is not set up for Codex, so judge instructions were not changed.")
        return blocked("ModelWarden hooks mode is not set up for Codex, so the mode was not changed.")
    if judge_match:
        directive, error = parse_judge_directive(judge_match.group(1))
        if error or directive is None:
            return blocked(error or SESSION_JUDGE_USAGE)
        judge_body: dict[str, Any] = {
            "client": "codex",
            "session_id": session_id,
            "action": directive["action"],
            "origin": "user_prompt_submit",
        }
        if "instructions" in directive:
            judge_body["instructions"] = directive["instructions"]
        try:
            status, response, _ep = request_with_failover(
                state,
                env,
                "POST",
                "/v1/hooks/session-judge-instructions",
                body=judge_body,
                session_id=session_id,
                timeout=SESSION_MODE_TIMEOUT_SECONDS,
                extra_headers=correlation_headers(env, state=state),
            )
        except (HookFailure, OSError, http.client.HTTPException) as error_exc:
            return blocked(
                f"ModelWarden at {display_base_url(state['base_url'])} could not be reached ({describe_network_error(error_exc)}), so judge instructions were not changed."
            )
        try:
            answer = json.loads(response.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            answer = None
        if status == 200 and isinstance(answer, dict) and answer.get("ok") is True:
            message = answer.get("message")
            return blocked(message if isinstance(message, str) and message else "ModelWarden: done.")
        if status == 401:
            return blocked(
                "ModelWarden rejected the client key (HTTP 401), so judge instructions were not changed; check MODELWARDEN_CLIENT_API_KEY or MODELWARDEN_CLIENT_KEY_HELPER."
            )
        why = answer.get("error") if isinstance(answer, dict) and isinstance(answer.get("error"), str) else f"HTTP {status}"
        return blocked(f"ModelWarden did not update judge instructions: {why}.")
    mode = match.group(1).lower().replace("-", "_")
    if mode == "status":
        if (match.group(2) or "").strip():
            return blocked("ModelWarden: status takes no arguments.")
        reach = "does not answer"
        active_base = state["base_url"]
        try:
            resp_status, _resp_body, ep = request_with_failover(
                state,
                env,
                "GET",
                "/health",
                session_id=session_id,
                timeout=2.0,
                with_auth=False,
            )
            active_base = ep["base_url"]
            reach = "answers" if resp_status == 200 else f"answers with HTTP {resp_status}"
        except Exception:  # noqa: BLE001
            reach = "does not answer"
        offline = offline_mode("codex", session_id, env)
        if offline:
            until = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(offline["expires_at"]))
            session_mode = f"offline until {until} (signed proxy grant)"
        else:
            session_mode = "active (checks enabled)"
        key_state = "found" if client_key(env, endpoint=_state_endpoints(state)[0]) else "missing (no client key discovered)"
        fail_policy = "allow (fail-open)" if fail_open_requested(env, state) else "block (fail-closed)"
        base = display_base_url(active_base).rstrip("/")
        return blocked(
            "\n".join(
                [
                    "ModelWarden status",
                    "plugin: modelwarden-codex",
                    f"proxy: {reach} ({base})",
                    f"client key: {key_state}",
                    f"if unreachable: {fail_policy}",
                    f"session mode: {session_mode}",
                    "commands: modelwarden: on | audit [2h] | heuristics-only [2h] | offline [2h] | append-extra-judge-instructions [text|+ text|show|clear] | status (or $modelwarden-codex:modelwarden-*)",
                    f"dashboard: {base}/admin/judge (judge settings) · {base}/admin/approvals (approvals)",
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
        status, response, _ep = request_with_failover(
            state,
            env,
            "POST",
            "/v1/hooks/session-mode",
            body=body,
            session_id=session_id,
            timeout=SESSION_MODE_TIMEOUT_SECONDS,
            extra_headers=correlation_headers(env, state=state),
        )
    except (HookFailure, OSError, http.client.HTTPException) as error:
        return blocked(f"ModelWarden at {display_base_url(state['base_url'])} could not be reached ({describe_network_error(error)}), so the mode was not changed.")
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
    link = display_base_url(base_url) + url if isinstance(url, str) and AUDIT_URL_PATTERN.match(url) else None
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
    """The person-facing line for the proxy's optional ``license_warning``:
    its message, with the cutoff when one is set. Every field is re-checked here;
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


STRUCTURED_LABEL = re.compile(r"^[A-Za-z0-9_.:/-]{1,120}\Z")
LICENSE_REFUSAL_CODES = frozenset(
    {
        "license_required",
        "update_required",
        "license_api_locked",
        "license_credential_unavailable",
    }
)


def _structured_label(value: Any) -> str | None:
    return value if isinstance(value, str) and STRUCTURED_LABEL.match(value) else None


def format_structured_reason(
    verdict: Mapping[str, Any],
    fallback: str = "ModelWarden safety policy",
    *,
    summary: str | None = None,
) -> str:
    details = verdict.get("details") if isinstance(verdict.get("details"), Mapping) else {}
    rule_id = _structured_label(verdict.get("rule_id")) or _structured_label(details.get("rule_id"))
    raw_code = _structured_label(verdict.get("code")) or _structured_label(details.get("code"))
    code = None if (not rule_id and raw_code in LICENSE_REFUSAL_CODES) else raw_code
    raw_reason = bounded(verdict.get("reason")) if isinstance(verdict.get("reason"), str) else ""
    primary = rule_id or code
    secondary = code if rule_id and code and code != rule_id else None
    clean_summary = summary.strip() if isinstance(summary, str) and summary.strip() else ""
    if clean_summary and not (primary and clean_summary == primary and raw_reason):
        base = clean_summary
    elif raw_reason:
        base = raw_reason
    else:
        base = fallback
    if not primary:
        return base
    text = base
    if f"[{primary}]" not in text:
        text = f"[{primary}] {text}"
    if secondary and secondary not in text:
        text = f"{text} (code: {secondary})"
    return text


def decision_output(verdict: Mapping[str, Any], state: Mapping[str, Any]) -> dict[str, Any] | None:
    """The decision part of the hook output, or None for no objection."""
    summary, link = explain_details(verdict.get("details"), state["base_url"])
    deny_text = format_structured_reason(verdict, "ModelWarden safety policy")
    ask_text = format_structured_reason(verdict, "ModelWarden safety policy", summary=summary)
    suffix = f" (details: {link})" if link else ""
    decision = verdict.get("decision")
    if decision == "none":
        notice = verdict.get("notice")
        if isinstance(notice, str) and notice:
            sys.stderr.write(f"[modelwarden] {bounded(notice)}\n")
        return None
    if decision == "deny":
        return deny(f"Blocked by ModelWarden: {deny_text}{suffix}")
    if decision == "ask":
        # Codex ignores a hook ask (the call would run). The proxy holds Codex asks
        # for the dashboard itself, so an ask here means an older proxy: block it.
        return deny(
            "ModelWarden asks for confirmation, which Codex hooks cannot show, so the call is blocked: "
            f"{ask_text}{suffix}"
        )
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
    descriptor: int | None = None
    try:
        path = codex_home(env) / "session_index.jsonl"
        descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode):
            return None
        if hasattr(os, "getuid") and info.st_uid != os.getuid():
            return None
        tail = _read_tail(descriptor, info.st_size, THREAD_INDEX_TAIL_BYTES)
    except (OSError, HookFailure):
        return None
    finally:
        if descriptor is not None:
            try:
                os.close(descriptor)
            except OSError:
                pass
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


def _tool_result_status(payload: Mapping[str, Any]) -> str:
    if payload.get("is_error") is True or payload.get("status") in ("error", "failed"):
        return "error"
    output = payload.get("output")
    if isinstance(output, str):
        first = output.lstrip()
        if first.startswith("Exit code: ") and not first.startswith("Exit code: 0"):
            return "error"
    return "ok"


def _transcript_messages(data: bytes, partial_first_line: bool, current_call_id: str | None = None) -> list[dict[str, str]]:
    lines = data.split(b"\n")
    if partial_first_line and lines:
        lines = lines[1:]
    messages: list[dict[str, str]] = []
    call_records: dict[str, tuple[int, str]] = {}
    for line in lines:
        if not line.strip():
            continue
        try:
            entry = json.loads(line.decode("utf-8", errors="replace"))
        except (ValueError, RecursionError):
            continue
        # Attach content-free `[tool result NAME: ok|error]` onto matching earlier call records;
        # unmatched outputs are dropped and tool output content is never sent.
        if isinstance(entry, dict) and entry.get("type") == "response_item":
            item_payload = entry.get("payload")
            if isinstance(item_payload, dict) and item_payload.get("type") in (
                "function_call_output",
                "custom_tool_call_output",
                "local_shell_call_output",
            ):
                cid = item_payload.get("call_id")
                if isinstance(cid, str) and cid and cid != current_call_id and cid in call_records:
                    idx, tool_name = call_records.pop(cid)
                    messages[idx]["content"] += f"\n[tool result {tool_name}: {_tool_result_status(item_payload)}]"
                continue
        found = _message_text(entry, current_call_id)
        if found is not None:
            # Whole: only the body limit (_fit_context_to_body) ever leaves anything out.
            msg_idx = len(messages)
            messages.append({"role": found[0], "content": found[1]})
            if isinstance(entry, dict) and entry.get("type") == "response_item":
                item_payload = entry.get("payload")
                if isinstance(item_payload, dict):
                    kind = item_payload.get("type")
                    cid = item_payload.get("call_id")
                    if kind in ("function_call", "custom_tool_call", "local_shell_call") and isinstance(cid, str) and cid:
                        tool_name = _record_name("local_shell" if kind == "local_shell_call" else item_payload.get("name"))
                        call_records[cid] = (msg_idx, tool_name)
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
    """A user message holding the user's own words: not a configured wake line, not a post
    relayed from another agent."""
    return (
        message["role"] == "user"
        and not _is_wake_line(message["content"])
        and not _agent_relay(message["content"])
    )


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


def _is_within_codex_session_root(path: str, env: Mapping[str, str]) -> bool:
    try:
        home = codex_home(env)
    except HookFailure:
        return False
    try:
        resolved = os.path.realpath(path)
    except OSError:
        return False
    for name in ("sessions", "archived_sessions"):
        root = os.path.realpath(home / name)
        try:
            if os.path.commonpath([resolved, root]) == root and resolved != root:
                return True
        except ValueError:
            continue
    return False


def read_transcript_context(
    path: Any,
    *,
    tail_bytes: int = CONTEXT_TAIL_BYTES,
    scan_bytes: int = CONTEXT_REQUEST_SCAN_BYTES,
    max_messages: int | None = None,
    current_call_id: str | None = None,
    env: Mapping[str, str] | None = None,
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
    if env is not None and not _is_within_codex_session_root(path, env):
        return []
    try:
        pre_info = os.lstat(path)
        if not stat.S_ISREG(pre_info.st_mode):
            return []
        # O_NONBLOCK so a FIFO cannot hang the open; the regular-file check follows. On Windows a
        # reparse point is refused instead of followed (D6).
        descriptor = _open_owned_file(Path(path))
    except (HookFailure, OSError, ValueError):
        return []
    try:
        info = os.fstat(descriptor)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_dev != pre_info.st_dev
            or info.st_ino != pre_info.st_ino
            or not _owner_matches(descriptor, info)
        ):
            return []
        if not _on_windows() and (info.st_mode & 0o022):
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
    retry_ms: Any = None,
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
    # The owner's Offline mode for this session: act as if ModelWarden were not installed,
    # except ModelWarden's own self-protection state and session-mode controls stay guarded.
    if offline_mode("codex", data["session_id"], env):
        if _touches_protected_self_state(data.get("tool_input")):
            return {
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": "deny",
                    "permissionDecisionReason": "Blocked by ModelWarden: self-protection state and session-mode controls remain protected while Offline.",
                }
            }
        return None
    payload = {
        "client": "codex",
        "session_id": data["session_id"],
        "tool_use_id": sanitize_label(data.get("tool_use_id"), 256),
        "agent_id": sanitize_label(data.get("agent_id"), 128),
        "tool_name": data["tool_name"],
        "tool_input": data.get("tool_input"),
        "cwd": _optional(data.get("cwd")),
        "permission_mode": _optional(data.get("permission_mode")),
        # The OS this agent runs on, which picks the judge's read lists (owner
        # #20126). Always sent: it is not host identity and names no machine.
        "client_os": sys.platform,
    }
    payload = {name: value for name, value in payload.items() if value is not None or name == "tool_input"}
    if send_host_identity_enabled(env, state):
        host = machine_host()
        if host:
            payload["host"] = host
        project_dir = _optional(data.get("project_dir")) or _optional(env.get("CODEX_PROJECT_DIR"))
        if project_dir:
            payload["project_dir"] = project_dir
        name = codex_thread_name(env, data["session_id"])
        if name:
            payload["terminal_name"] = name
            payload["terminal_name_source"] = "codex_thread_name"
    if send_context_enabled(env, state):
        messages = read_transcript_context(
            data.get("transcript_path"),
            current_call_id=_optional(data.get("tool_use_id")),
            env=env,
        )
        if messages:
            context_obj: dict[str, Any] = {"messages": messages, "records": RECORDS_MARK}
            if any(_user_words(message) for message in messages):
                context_obj["latest_requests"] = CONTEXT_LATEST_REQUESTS_MARK
            payload["context"] = context_obj
            # Under the proxy's body limit: only the context shrinks, never the call.
            payload = _fit_context_to_body(payload)
    # What is left of the hook's wait, declared so the proxy answers (and ends a held
    # approval) before it; the proxy only ever answers sooner because of it.
    if deadline is None:
        deadline = time.monotonic() + hook_wait_seconds(state["timeout_seconds"], read_hook_budget(env, data["session_id"]))
    extra_headers = correlation_headers(env, state=state)

    def _build_body(current_deadline: float | None) -> dict[str, Any]:
        dl = current_deadline if current_deadline is not None else deadline
        payload["client_deadline_ms"] = max(1, int((dl - time.monotonic()) * 1000))
        return payload

    try:
        status, body, active_endpoint = request_with_failover(
            state,
            env,
            "POST",
            "/v1/hooks/tool-call",
            build_body=_build_body,
            session_id=data["session_id"],
            deadline=deadline,
            extra_headers=extra_headers,
            retry_ms=retry_ms,
            soft_restart_retry=True,
        )
    except HookFailure:
        raise
    except (OSError, http.client.HTTPException) as error:
        raise HookFailure(f"ModelWarden at {display_base_url(state['base_url'])} is unreachable: {describe_network_error(error)}") from error
    active_base_url = active_endpoint["base_url"]
    if status == 401:
        raise HookFailure(
            f"ModelWarden at {display_base_url(active_base_url)} rejected the client key (HTTP 401); "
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
        # Only update or clear cached output_redaction when explicitly present;
        # omitted or malformed fields (e.g. try_read contention / older peer)
        # must preserve the last known policy.
        if "output_redaction" in verdict:
            raw_redaction = verdict.get("output_redaction")
            parsed_redaction = normalize_output_redaction(raw_redaction)
            explicit_off = raw_redaction is None or (
                isinstance(raw_redaction, dict) and raw_redaction.get("mode") == "off"
            )
            if parsed_redaction is not None:
                active_origin = _canonical_redaction_origin(active_base_url)
                if active_origin is not None:
                    parsed_redaction = dict(parsed_redaction, origin=active_origin)
                received["output_redaction"] = parsed_redaction
            elif explicit_off:
                received["output_redaction"] = None
    verdict_state = dict(state, base_url=active_base_url) if active_base_url != state["base_url"] else state
    return verdict_output(verdict, verdict_state)


def get_json(
    base_url: str,
    path: str,
    key: str | None,
    timeout: float,
    _state: dict[str, bool] | None = None,
    *,
    connect_timeout: float | None = None,
    ca_cert: str | None = None,
) -> tuple[int, bytes]:
    """One GET with a fast connect timeout and full response deadline. Returns (status, body)."""
    connection, prefix = _open_http_connection(base_url, timeout, connect_timeout=connect_timeout, ca_cert=ca_cert)
    try:
        headers = {"Accept": "application/json"}
        if key:
            headers["Authorization"] = f"Bearer {key}"
        connection.request("GET", f"{prefix}{path}", headers=headers)
        response = connection.getresponse()
        if _state is not None:
            _state["response_received"] = True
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
        status, body, _ep = request_with_failover(
            state,
            env,
            "GET",
            "/v1/license-warning",
            session_id=session_id if isinstance(session_id, str) else None,
            timeout=SESSION_START_TIMEOUT_SECONDS,
        )
        if status != 200:
            return None
        answer = json.loads(body.decode("utf-8"))
        text = license_warning_text(answer.get("warning")) if isinstance(answer, dict) else None
        return {"systemMessage": text} if text else None
    except Exception:  # noqa: BLE001 - informational, never alters or delays the session
        return None


def tool_outcome(raw: str, env: Mapping[str, str]) -> dict[str, Any] | None:
    """PostToolUse / PostToolUseFailure: report the call outcome. When output redaction is
    enabled with ``codex_block_on_secret_leak``, also inspect tool output/errors (including
    failed tool runs) and emit ``decision: block`` on high-confidence secret leaks (or on
    failure under ``fail_closed``)."""
    fail_closed = False
    try:
        data = json.loads(raw)
        if not isinstance(data, dict) or not isinstance(data.get("session_id"), str) or not data["session_id"]:
            return None
        session_id = data["session_id"]
        if offline_mode("codex", session_id, env):
            return None
        redaction_state, redaction = read_output_redaction_state(env, session_id)
        if redaction_state == "error":
            fail_closed = True
            return {
                "decision": "block",
                "reason": "ModelWarden output redaction failed closed: redaction policy could not be read.",
            }
        fail_closed = redaction is not None and redaction.get("fail_policy") == "fail_closed"
        should_inspect_policy = redaction is not None and (
            redaction.get("mode") == "block" or redaction.get("codex_block_on_secret_leak") is True
        )
        state = load_state(env)
        if state is None:
            if fail_closed and should_inspect_policy:
                return {
                    "decision": "block",
                    "reason": "ModelWarden output redaction failed closed: hook state unavailable.",
                }
            return None
        is_failed = (
            data.get("hook_event_name") == "PostToolUseFailure"
            or data.get("is_error") is True
            or data.get("tool_status") == "failure"
            or data.get("outcome") == "failed"
        )
        outcome = "failed" if is_failed else "ran"
        base_body = {
            "client": "codex",
            "session_id": session_id,
            "tool_use_id": sanitize_label(data.get("tool_use_id"), 256),
            "tool_name": _optional(data.get("tool_name")),
            "outcome": outcome,
        }
        base_body = {name: value for name, value in base_body.items() if value is not None}
        has_output = "tool_response" in data or "tool_output" in data
        raw_output = data.get("tool_response") if "tool_response" in data else data.get("tool_output")
        raw_error = data.get("tool_error") if "tool_error" in data else data.get("error")
        has_error_text = isinstance(raw_error, str) and raw_error != ""
        if has_output and raw_output is not None and has_error_text:
            if isinstance(raw_output, str):
                tool_output: Any = f"{raw_output}\n{raw_error}" if raw_output else raw_error
            else:
                tool_output = {"output": raw_output, "error": raw_error}
            has_scan_payload = True
        elif has_output and raw_output is not None:
            tool_output = raw_output
            has_scan_payload = True
        elif isinstance(raw_error, str):
            tool_output = raw_error
            has_scan_payload = True
        else:
            tool_output = None
            has_scan_payload = False
        inspect_output = should_inspect_policy and has_scan_payload
        if not inspect_output:
            request_with_failover(
                state,
                env,
                "POST",
                "/v1/hooks/tool-outcome",
                body=base_body,
                session_id=session_id,
                timeout=OUTCOME_TIMEOUT_SECONDS,
                extra_headers=correlation_headers(env, state=state),
            )
            return None

        try:
            if isinstance(tool_output, str):
                encoded_len = len(tool_output.encode("utf-8"))
            else:
                encoded_len = len(json.dumps(tool_output, ensure_ascii=False).encode("utf-8"))
        except (TypeError, ValueError, RecursionError):
            encoded_len = OUTPUT_REDACTION_MAX_BYTES + 1
        if encoded_len > OUTPUT_REDACTION_MAX_BYTES:
            if fail_closed:
                return {
                    "decision": "block",
                    "reason": "ModelWarden blocked this tool output: exceeded 512 KiB redaction inspection limit under fail-closed policy.",
                }
            request_with_failover(
                state,
                env,
                "POST",
                "/v1/hooks/tool-outcome",
                body=base_body,
                session_id=session_id,
                timeout=OUTCOME_TIMEOUT_SECONDS,
                extra_headers=correlation_headers(env, state=state),
            )
            return None

        body = dict(base_body, tool_result=tool_output)
        bound_origin = redaction.get("origin") if isinstance(redaction, dict) else None
        origin_filter = (
            (lambda ep: _canonical_redaction_origin(ep.get("base_url")) == bound_origin)
            if isinstance(bound_origin, str) and bound_origin
            else None
        )
        try:
            status, resp_body, _ep = request_with_failover(
                state,
                env,
                "POST",
                "/v1/hooks/tool-outcome",
                body=body,
                session_id=session_id,
                timeout=OUTPUT_REDACTION_TIMEOUT_SECONDS,
                extra_headers=correlation_headers(env, state=state),
                max_response_bytes=MAX_OUTCOME_RESPONSE_BYTES,
                filter_endpoint=origin_filter,
            )
        except Exception:  # noqa: BLE001
            if fail_closed:
                return {
                    "decision": "block",
                    "reason": "ModelWarden output redaction failed closed: local proxy could not be reached.",
                }
            return None
        if status != 200:
            if fail_closed:
                return {
                    "decision": "block",
                    "reason": f"ModelWarden output redaction failed closed: proxy returned HTTP {status}.",
                }
            return None
        try:
            answer = json.loads(resp_body.decode("utf-8"))
        except (ValueError, UnicodeDecodeError, RecursionError):
            if fail_closed:
                return {
                    "decision": "block",
                    "reason": "ModelWarden output redaction failed closed: unreadable proxy response.",
                }
            return None
        if not isinstance(answer, dict):
            if fail_closed:
                return {
                    "decision": "block",
                    "reason": "ModelWarden output redaction failed closed: unreadable proxy response.",
                }
            return None
        action = answer.get("extension_action")
        if action == "block":
            if "redacted_content" in answer and answer.get("redacted_content") is not None:
                if fail_closed:
                    return {
                        "decision": "block",
                        "reason": "ModelWarden output redaction failed closed: contradictory proxy response.",
                    }
                return None
            reason = answer.get("extension_block_reason")
            if reason is not None and not isinstance(reason, str):
                if fail_closed:
                    return {
                        "decision": "block",
                        "reason": "ModelWarden output redaction failed closed: invalid block reason.",
                    }
                reason = None
            if not isinstance(reason, str) or not reason:
                reason = "ModelWarden blocked this tool output because it contained sensitive credentials."
            return {"decision": "block", "reason": reason}
        if action == "redact":
            if not isinstance(answer.get("redacted_content"), (str, dict, list)):
                if fail_closed:
                    return {
                        "decision": "block",
                        "reason": "ModelWarden output redaction failed closed: invalid redacted proxy response.",
                    }
                return None
            return {
                "decision": "block",
                "reason": "ModelWarden blocked this tool output because it contained sensitive credentials (in-place redaction is unavailable in Codex).",
            }
        if action in ("allow", "none") or ("extension_action" not in answer and answer.get("recorded") is True):
            return None
        if fail_closed:
            return {
                "decision": "block",
                "reason": "ModelWarden output redaction failed closed: invalid proxy response action.",
            }
        return None
    except Exception:  # noqa: BLE001 - informational report unless fail-closed redaction triggered
        if fail_closed:
            return {
                "decision": "block",
                "reason": "ModelWarden output redaction failed closed: internal hook error.",
            }
        return None


def resolve_stop_timeout_seconds(env: Mapping[str, str]) -> float:
    raw = (env.get("MODELWARDEN_STOP_TIMEOUT_MS") or "").strip()
    if not raw:
        return STOP_TIMEOUT_SECONDS
    try:
        ms = float(raw)
    except ValueError:
        return STOP_TIMEOUT_SECONDS
    if not (ms > 0.0) or ms != ms:
        return STOP_TIMEOUT_SECONDS
    return min(max(1.0, ms / 1000.0), STOP_MAX_TIMEOUT_SECONDS)


def truncate_utf8_bytes(text: Any, max_bytes: int = STOP_FINAL_RESPONSE_MAX_BYTES) -> str:
    """Truncate text to at most ``max_bytes`` UTF-8 bytes on a Unicode codepoint boundary."""
    if not isinstance(text, str) or not text or max_bytes <= 0:
        return ""
    encoded = text.encode("utf-8", errors="replace")
    if len(encoded) <= max_bytes:
        return encoded.decode("utf-8")
    return encoded[:max_bytes].decode("utf-8", errors="ignore")


def _latest_assistant_message(messages: list[dict[str, str]]) -> str:
    for msg in reversed(messages):
        if msg.get("role") == "assistant":
            content = msg.get("content")
            if isinstance(content, str):
                trimmed = content.strip()
                if trimmed and not trimmed.startswith("[tool call "):
                    return trimmed
    return ""


def _latest_user_message(messages: list[dict[str, str]]) -> str:
    for msg in reversed(messages):
        if msg.get("role") == "user":
            content = msg.get("content")
            if isinstance(content, str) and content.strip():
                return content.strip()
    return ""


def stop_hook(raw: str, env: Mapping[str, str]) -> dict[str, Any] | None:
    """Stop: opt-in Completion Guard & file-lease release (POST /v1/hooks/stop).

    Strictly fail-open: every transport/timeout/HTTP/parse/state error returns None
    so the agent turn is never trapped. Checks ``stop_hook_active`` for anti-loop
    protection, forwards ``agent_id`` for subagent isolation, and truncates
    ``final_response`` / ``user_prompt`` safely to <= 16 KiB UTF-8.
    """
    try:
        state = load_state(env)
        if state is None:
            return None
        data = json.loads(raw)
        if not isinstance(data, dict):
            return None
        # Hard anti-loop guard: never bounce twice on harness re-entry.
        if data.get("stop_hook_active") is True or data.get("stopHookActive") is True:
            return None
        session_id = data.get("session_id")
        if not isinstance(session_id, str) or not session_id:
            return None
        if offline_mode("codex", session_id, env):
            return None

        agent_id = sanitize_label(data.get("agent_id") or data.get("agentId"), 128)
        final_response = ""
        for field in ("last_assistant_message", "final_response", "assistant_response", "message"):
            val = data.get(field)
            if isinstance(val, str) and val.strip():
                final_response = val
                break
        user_prompt = ""
        for field in ("user_prompt", "userPrompt"):
            val = data.get(field)
            if isinstance(val, str) and val.strip():
                user_prompt = val
                break
        if (not final_response or not user_prompt) and send_context_enabled(env, state):
            messages = read_transcript_context(data.get("transcript_path"), env=env)
            if not final_response:
                final_response = _latest_assistant_message(messages)
            if not user_prompt:
                user_prompt = _latest_user_message(messages)

        extra_headers = correlation_headers(env, state=state)
        terminal_key = _optional(data.get("terminal_key")) or _optional(
            extra_headers.get("X-ModelWarden-Terminal-Id")
        )
        body: dict[str, Any] = {
            "client": "codex",
            "session_id": session_id,
            "final_response": truncate_utf8_bytes(final_response, STOP_FINAL_RESPONSE_MAX_BYTES),
        }
        if user_prompt:
            body["user_prompt"] = truncate_utf8_bytes(user_prompt, STOP_FINAL_RESPONSE_MAX_BYTES)
        if agent_id is not None:
            body["agent_id"] = agent_id
        if terminal_key is not None:
            body["terminal_key"] = terminal_key

        status, resp_body, _ep = request_with_failover(
            state,
            env,
            "POST",
            "/v1/hooks/stop",
            body=body,
            session_id=session_id,
            timeout=resolve_stop_timeout_seconds(env),
            extra_headers=extra_headers,
        )
        if status != 200:
            return None
        answer = json.loads(resp_body.decode("utf-8"))
        if (
            isinstance(answer, dict)
            and answer.get("action") == "bounce"
            and isinstance(answer.get("challenge"), str)
            and answer["challenge"].strip()
        ):
            return {"decision": "block", "reason": answer["challenge"].strip()}
        return None
    except Exception:  # noqa: BLE001 - strictly fail-open, never traps a turn
        return None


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
    mode = ""
    if argv:
        if argv[0] == "--event" and len(argv) >= 2:
            mode = argv[1].strip().lower()
        elif argv[0].startswith("--event="):
            mode = argv[0].split("=", 1)[1].strip().lower()
        else:
            mode = argv[0].strip().lower()
    if mode == "tool-outcome":
        output = tool_outcome(stdin.read(), env)
        if output is not None:
            stdout.write(json.dumps(output, ensure_ascii=True) + "\n")
            stdout.flush()
        return 0
    if mode == "session-start":
        output = session_start(stdin.read(), env)
        if output is not None:
            stdout.write(json.dumps(output, ensure_ascii=True) + "\n")
            stdout.flush()
        return 0
    if mode == "user-prompt-submit":
        output = user_prompt_submit(stdin.read(), env)
        if output is not None:
            stdout.write(json.dumps(output, ensure_ascii=True) + "\n")
            stdout.flush()
        return 0
    if mode == "stop":
        stop_timer = threading.Timer(resolve_stop_timeout_seconds(env) + 0.5, lambda: exit_fn(0))
        stop_timer.daemon = True
        stop_timer.start()
        try:
            output = stop_hook(stdin.read(), env)
        finally:
            stop_timer.cancel()
        if output is not None:
            stdout.write(json.dumps(output, ensure_ascii=True) + "\n")
            stdout.flush()
        return 0
    if mode == "":
        raw = stdin.read()
        try:
            peek = json.loads(raw)
        except ValueError:
            peek = None
        if isinstance(peek, dict) and str(peek.get("hook_event_name") or "").strip().lower() == "stop":
            stop_timer = threading.Timer(resolve_stop_timeout_seconds(env) + 0.5, lambda: exit_fn(0))
            stop_timer.daemon = True
            stop_timer.start()
            try:
                output = stop_hook(raw, env)
            finally:
                stop_timer.cancel()
            if output is not None:
                stdout.write(json.dumps(output, ensure_ascii=True) + "\n")
                stdout.flush()
        return 0
    if mode != "pre-tool-use":
        return 0

    # The one place the final answer is written: whichever of the main flow and the
    # watchdog gets here first decides; the other stays silent.
    lock = threading.Lock()
    finished = False
    flushed = False

    def finish(output: dict[str, Any] | None, note: str | None = None, *, from_watchdog: bool = False) -> bool:
        nonlocal finished, flushed
        with lock:
            if finished:
                return False
            if note:
                try:
                    sys.stderr.write(note)
                except Exception:  # noqa: BLE001
                    pass
            wrote_ok = True
            if output is not None:
                try:
                    stdout.write(json.dumps(output, ensure_ascii=True) + "\n")
                    stdout.flush()
                    flushed = True
                except Exception:  # noqa: BLE001
                    # R6-10 / R6-11: do not latch completion when write/flush fails.
                    wrote_ok = False
            else:
                flushed = True
            if not wrote_ok:
                return False
            finished = True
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

    # Arm the watchdog BEFORE reading stdin or cache I/O so a hanging stdin
    # pipe can never stall until Codex's 3600s fail-open timeout; lengthen
    # afterwards only when a valid kept T extends the wait.
    deadline = arm(state["timeout_seconds"])
    received: dict[str, Any] = {}
    try:
        raw = stdin.read()
        wait = hook_wait_seconds(state["timeout_seconds"], read_hook_budget(env, _session_id_of(raw)))
        if wait > state["timeout_seconds"]:
            timers[0].cancel()
            deadline = arm(wait)
        output = pre_tool_use(raw, env, state, deadline, received)
    except HookFailure as failure:
        fail(failure, state)
        return 0
    finally:
        for timer in timers:
            timer.cancel()
    if received and "output_redaction" in received:
        persisted = write_output_redaction(env, received["session_id"], received["output_redaction"])
        if not persisted:
            next_policy = received["output_redaction"]
            _prev_state, prev_policy = read_output_redaction_state(env, received["session_id"])
            if (
                (isinstance(next_policy, dict) and next_policy.get("fail_policy") == "fail_closed")
                or (isinstance(prev_policy, dict) and prev_policy.get("fail_policy") == "fail_closed")
            ):
                fail("could not persist output-redaction policy", state)
                return 0
    delivered = finish(output)
    if not delivered:
        return 1
    if delivered and received:
        try:
            writer = threading.Thread(
                target=write_hook_budget,
                args=(env, received["session_id"], received["hook_budget_ms"]),
                daemon=True,
            )
            writer.start()
        except RuntimeError:
            return 0
        writer.join(HOOK_BUDGET_WRITE_WAIT_SECONDS)
        if writer.is_alive() and flushed:
            hard_exit_fn(0)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
