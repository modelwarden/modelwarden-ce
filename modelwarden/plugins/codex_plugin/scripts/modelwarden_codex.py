#!/usr/bin/env python3
"""Manage ModelWarden's narrow, reversible Codex-side integration."""

from __future__ import annotations

import argparse
import base64
import errno
import hashlib
import http.client
import importlib.util
import json
import os
import re
import socket
import ssl
import stat
import sys
import tempfile
import threading
import time
import tomllib
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Iterator, Mapping
from urllib.parse import urlsplit, urlunsplit

# Native Windows has no fcntl (Codex Windows port, plan codex-hooks-windows.md
# C1): the lock helper below uses msvcrt there. Each import is optional so the
# controller, and the MCP server that imports it, load on either platform.
try:
    import fcntl
except ImportError:  # Windows
    fcntl = None  # type: ignore[assignment]
try:
    import msvcrt
except ImportError:  # POSIX
    msvcrt = None  # type: ignore[assignment]

# Schema 3 is profile-first.  Schema 2 is the historical global-root layout
# and is accepted only by the guarded migration path below.  Schema 1 is kept
# as a catalog-integrity migration for installations that predate schema 2.
SCHEMA_VERSION = 3
GLOBAL_SCHEMA_VERSION = 2
LEGACY_SCHEMA_VERSION = 1
DEFAULT_REFRESH_INTERVAL_SECONDS = 300
MIN_REFRESH_INTERVAL_SECONDS = 5
MAX_REFRESH_INTERVAL_SECONDS = 86_400
DEFAULT_TIMEOUT_SECONDS = 10.0
MAX_STATE_BYTES = 256 * 1024
MAX_CONFIG_BYTES = 4 * 1024 * 1024
MAX_CREDENTIAL_BYTES = 16 * 1024
LOCK_TIMEOUT_SECONDS = 5.0
PROVIDER_ID = "modelwarden"
# Display-only terminal identity (user04): static provider headers that let the
# dashboard's Audit and Logs pages name the client and machine of a routed call.
# They never change a decision. The host name is recorded once, at setup.
ROUTED_CLIENT_HEADER = "x-modelwarden-client"
ROUTED_HOST_HEADER = "x-modelwarden-host"
ROUTED_CLIENT_LABEL = "codex"
HOST_IDENTITY_MAX_BYTES = 128
HOST_IDENTITY_FALSE_VALUES = ("0", "false", "no", "off")
BEGIN_MARKER = "# BEGIN MODELWARDEN CODEX PLUGIN (managed; use the plugin to edit)"
END_MARKER = "# END MODELWARDEN CODEX PLUGIN"
MANAGED_KEYS = ("model", "model_provider", "model_reasoning_effort", "model_catalog_json")
# While active, the plugin owns the provider and catalog selection. Model and effort stay the user's choice:
# the Codex App's own picker writes them into the root config (owner decision 2026-10-06).
OWNED_ROOT_KEYS = ("model_provider", "model_catalog_json")
USER_SELECTABLE_ROOT_KEYS = ("model", "model_reasoning_effort")
WILDCARD_RE = re.compile(r"[*?\[\]]")
# Windows sharing violations (an antivirus scan or another reader holding the
# file) get a short bounded retry on replace and remove; POSIX never retries.
WINDOWS_SHARING_RETRIES = 5
WINDOWS_SHARING_DELAY_SECONDS = 0.05


def _on_windows() -> bool:
    """The controller's one platform predicate: native Windows Python.

    Every Windows decision goes through it (tests replace it). Plan
    codex-hooks-windows.md I0: until a hook launcher is proven to start on
    Windows, only ``hooks_mode`` status and proxy run there; everything else
    refuses (``unsupported_platform``), and ``hooks``/``both`` refuse with
    ``hooks_launcher_unproven``, because Codex runs a tool call unchecked when
    its hook cannot start."""
    return sys.platform == "win32"


# Controller actions allowed on native Windows besides hooks_mode status and proxy (plan I0's allow-list): none
# yet. An action is enabled there by adding it here, which also lifts the tests' Windows skips for it.
WINDOWS_ACTIONS: frozenset[str] = frozenset()


def _refused_on_this_platform(action: str) -> bool:
    """True while ``action`` refuses here with ``unsupported_platform`` (the tests key their skips on it)."""
    return _on_windows() and action not in WINDOWS_ACTIONS


def _hooks_launcher_unproven() -> bool:
    """True while hooks mode refuses here (plan I0): no hook launcher is proven to start on native Windows.
    C3 lifts it; the tests key their Windows skips on it."""
    return _on_windows()


def _refuse_on_windows(action: str) -> None:
    if _refused_on_this_platform(action):
        raise _error(
            "unsupported_platform",
            f"{action} is not available on native Windows yet; only hooks-mode status and proxy run there",
        )


def _load_defaults_helper() -> Any:
    path = Path(__file__).with_name("modelwarden_defaults.py")
    spec = importlib.util.spec_from_file_location("modelwarden_codex_defaults", path)
    if spec is None or spec.loader is None:
        raise RuntimeError("packaged defaults helper could not be loaded")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


DEFAULTS = _load_defaults_helper()
DEFAULT_BASE_URL = DEFAULTS.packaged_base_url()


def _load_catalog_helper() -> Any:
    path = Path(__file__).with_name("modelwarden-codex-models.py")
    spec = importlib.util.spec_from_file_location("modelwarden_codex_models", path)
    if spec is None or spec.loader is None:
        raise RuntimeError("catalog helper could not be loaded")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


CATALOG = _load_catalog_helper()


class ControllerError(RuntimeError):
    """A bounded error safe to return through the CLI or MCP protocol."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass(frozen=True)
class Paths:
    codex_home: Path
    config: Path
    root_config: Path
    native_cache: Path
    managed: Path
    state: Path
    catalog: Path
    credential: Path
    auth_helper: Path
    state_lock: Path
    worker_lock: Path


@dataclass(frozen=True)
class FileSnapshot:
    existed: bool
    content: bytes
    mode: int
    identity: tuple[int, int, int, int, int] | None = None

    def destination_token(self) -> Any:
        if not self.existed or self.identity is None:
            return None
        return (*self.identity, self.content)


@dataclass(frozen=True)
class TomlLine:
    start: int
    end: int
    text: str
    neutral_start: bool
    neutral_end: bool


def _error(code: str, message: str) -> ControllerError:
    return ControllerError(code, message)


def _check_deadline(deadline: float | None) -> None:
    """Stop bounded controller work once its MCP request budget is spent."""

    if deadline is not None and time.monotonic() >= deadline:
        raise _error("timeout", "ModelWarden Codex control exceeded its time bound")


def _validate_http_bearer(value: str, name: str) -> str:
    """Validate a header-safe credential without ever reflecting its value."""

    if not isinstance(value, str) or not value:
        raise _error("credential_error", f"{name} is invalid")
    try:
        encoded = value.encode("ascii")
    except UnicodeEncodeError as exc:
        raise _error("credential_error", f"{name} is not valid for an HTTP bearer header") from exc
    # http.client rejects control characters, and a non-ASCII value can raise
    # an otherwise uncaught UnicodeEncodeError while constructing a header.
    # Keep printable punctuation such as quotes/backslashes accepted for
    # compatibility with existing credentials, but reject whitespace/control
    # bytes that cannot form one bearer value.
    if len(encoded) > MAX_CREDENTIAL_BYTES or any(byte <= 0x20 or byte == 0x7F for byte in encoded):
        raise _error("credential_error", f"{name} is invalid for an HTTP bearer header")
    return value


def _paths(codex_home: str | Path | None = None) -> Paths:
    if codex_home is None:
        if _on_windows() and os.environ.get("MODELWARDEN_CODEX_HOME"):
            # Plan D5: on Windows one home rule for controller, hook and
            # launcher (CODEX_HOME, else the profile's .codex); the hook never
            # reads MODELWARDEN_CODEX_HOME, so it is refused here.
            raise _error("invalid_arguments", "MODELWARDEN_CODEX_HOME is not used on native Windows; set CODEX_HOME")
        raw = os.environ.get("MODELWARDEN_CODEX_HOME") or os.environ.get("CODEX_HOME")
        home = Path(raw).expanduser() if raw else Path.home() / ".codex"
    else:
        home = Path(codex_home).expanduser()
    home = home.absolute()
    managed = home / "modelwarden"
    return Paths(
        codex_home=home,
        config=home / "modelwarden.config.toml",
        root_config=home / "config.toml",
        native_cache=home / "models_cache.json",
        managed=managed,
        state=managed / "state.json",
        catalog=managed / "models.json",
        credential=managed / "client-api-key",
        auth_helper=managed / "bin" / "modelwarden-codex-auth",
        state_lock=managed / "state.lock",
        worker_lock=managed / "worker.lock",
    )


def _ensure_directory(path: Path, mode: int = 0o700) -> None:
    try:
        path.mkdir(parents=True, exist_ok=True, mode=mode)
        metadata = os.lstat(path)
    except OSError as exc:
        raise _error("filesystem_error", "Codex integration directory is unavailable") from exc
    if not stat.S_ISDIR(metadata.st_mode):
        raise _error("filesystem_error", "Codex integration path is not a directory")


def _ensure_layout(paths: Paths) -> None:
    _ensure_directory(paths.codex_home)
    _ensure_directory(paths.managed)
    _ensure_directory(paths.auth_helper.parent)


def _regular_file(path: Path, *, missing_ok: bool = False) -> os.stat_result | None:
    try:
        metadata = os.lstat(path)
    except FileNotFoundError:
        if missing_ok:
            return None
        raise _error("filesystem_error", "required managed file is missing") from None
    except OSError as exc:
        raise _error("filesystem_error", "managed file is unavailable") from exc
    if not stat.S_ISREG(metadata.st_mode):
        raise _error("filesystem_error", "managed path must be a regular file")
    return metadata


def _read_bounded(path: Path, limit: int, *, missing_ok: bool = False) -> bytes | None:
    # R8-47: single O_NOFOLLOW open + fstat instead of lstat-then-open pathname race.
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(path, flags)
    except FileNotFoundError:
        if missing_ok:
            return None
        raise _error("filesystem_error", "required managed file is missing") from None
    except OSError as exc:
        raise _error("filesystem_error", "managed file is unavailable") from exc
    try:
        metadata = os.fstat(fd)
        if not stat.S_ISREG(metadata.st_mode):
            raise _error("filesystem_error", "managed path must be a regular file")
        chunks = []
        remaining = limit + 1
        while remaining > 0:
            chunk = os.read(fd, remaining)
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        value = b"".join(chunks)
    except ControllerError:
        raise
    except OSError as exc:
        raise _error("filesystem_error", "managed file could not be read") from exc
    finally:
        os.close(fd)
    if len(value) > limit:
        raise _error("filesystem_error", "managed file exceeds its size bound")
    return value


def _refuse_shared_private_folder(folder: Path) -> None:
    """On Windows, check the destination folder with the hook's own ACL reader before writing any private file;
    refusal writes nothing. Python versions before the CVE-2024-4030 fix make os.mkdir(mode=0o700) folders
    that inherit the parent's access list, so a key written under a shared parent would be readable by other users."""
    if not _on_windows():
        return
    refusal = _hook_rules().windows_directory_refusal(folder, private=True)
    if refusal is not None:
        raise _error(
            "state_error",
            f"{refusal}, so nothing private was written there. On Python before 3.12.4, new folders inherit their "
            "parent's access: use 3.12.4 or newer, or a Codex home under your profile",
        )


def _atomic_private_write(
    path: Path,
    content: bytes,
    mode: int,
    *,
    expected: FileSnapshot | None = None,
) -> None:
    if expected is not None:
        _assert_file_snapshot(path, expected)
    if path.is_symlink():
        raise _error("filesystem_error", "managed output must not be a symlink")
    _ensure_directory(path.parent)
    _refuse_shared_private_folder(path.parent)
    temporary: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            dir=path.parent,
            prefix=f".{path.name}.",
            suffix=".tmp",
            mode="wb",
            delete=False,
        ) as handle:
            temporary = Path(handle.name)
            _set_private_mode(handle.fileno(), mode)
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        if expected is not None:
            _assert_file_snapshot(path, expected)
        _windows_sharing_retry(lambda: os.replace(temporary, path))
        temporary = None
    except OSError as exc:
        raise _error("filesystem_error", "managed output could not be written") from exc
    finally:
        if temporary is not None:
            try:
                temporary.unlink()
            except OSError:
                pass


def _snapshot_file(path: Path, limit: int) -> FileSnapshot:
    metadata = _regular_file(path, missing_ok=True)
    if metadata is None:
        return FileSnapshot(existed=False, content=b"", mode=0o600)
    content = _read_bounded(path, limit)
    assert content is not None
    return FileSnapshot(
        existed=True,
        content=content,
        mode=stat.S_IMODE(metadata.st_mode),
        identity=(
            metadata.st_dev,
            metadata.st_ino,
            metadata.st_size,
            metadata.st_mtime_ns,
            stat.S_IMODE(metadata.st_mode),
        ),
    )


def _snapshot_matches(left: FileSnapshot, right: FileSnapshot, *, identity: bool) -> bool:
    if left.existed != right.existed or left.content != right.content or left.mode != right.mode:
        return False
    return not identity or left.identity == right.identity


def _assert_file_snapshot(path: Path, expected: FileSnapshot) -> None:
    current = _snapshot_file(path, max(4 * 1024 * 1024, len(expected.content) + 1))
    if not _snapshot_matches(current, expected, identity=True):
        raise _error(
            "config_conflict",
            "a managed destination changed while the ModelWarden update was being prepared; retry the request",
        )


def _remove_regular_file(path: Path, *, expected: FileSnapshot | None = None) -> None:
    try:
        if expected is not None:
            _assert_file_snapshot(path, expected)
        if _regular_file(path, missing_ok=True) is not None:
            _windows_sharing_retry(path.unlink)
    except OSError as exc:
        raise _error("filesystem_error", "managed file could not be removed") from exc


def _set_private_mode(descriptor: int, mode: int) -> None:
    """POSIX: the exact mode. Native Windows has no POSIX mode bits (NTFS ACLs
    decide, plan codex-hooks-windows.md D6), so nothing is set there."""
    if not _on_windows():
        os.fchmod(descriptor, mode)


def _windows_sharing_retry(operation: Any) -> None:
    """Run a replace or remove. On native Windows a sharing violation
    (PermissionError while another process holds the file open) is retried a
    few times with a short growing delay; POSIX runs it exactly once."""
    attempts = WINDOWS_SHARING_RETRIES if _on_windows() else 1
    for attempt in range(attempts):
        try:
            operation()
            return
        except PermissionError:
            if attempt + 1 >= attempts:
                raise
            time.sleep(WINDOWS_SHARING_DELAY_SECONDS * (attempt + 1))


def _restore_snapshots(
    snapshots: Mapping[Path, FileSnapshot],
    *,
    preserve_backups: Mapping[Path, set[Path]] | None = None,
    created_backups: Mapping[Path, FileSnapshot] | None = None,
    published: Mapping[Path, FileSnapshot] | None = None,
    desired: Mapping[Path, FileSnapshot] | None = None,
) -> None:
    del preserve_backups  # R11-18: never glob-delete unrecognized concurrent backups.
    failures = False
    conflicts = False
    for path, snapshot in reversed(tuple(snapshots.items())):
        try:
            current = _snapshot_file(path, max(MAX_CONFIG_BYTES, len(snapshot.content) + 1))
            if _snapshot_matches(current, snapshot, identity=True):
                continue
            expected_published = published.get(path) if published is not None else None
            if expected_published is not None:
                if not _snapshot_matches(current, expected_published, identity=True):
                    conflicts = True
                    continue
            elif desired is not None:
                expected_desired = desired.get(path)
                if expected_desired is None or not _snapshot_matches(current, expected_desired, identity=False):
                    conflicts = True
                    continue
            else:
                conflicts = True
                continue
            if snapshot.existed:
                _atomic_private_write(path, snapshot.content, snapshot.mode, expected=current)
            else:
                _remove_regular_file(path, expected=current)
        except ControllerError as error:
            if error.code == "config_conflict":
                conflicts = True
            else:
                failures = True
    # Only remove backup files explicitly created by this transaction after
    # verifying their captured identity and contents. Concurrent backups left
    # by any other writer stay untouched.
    if created_backups:
        for backup_path, expected_backup in reversed(tuple(created_backups.items())):
            try:
                _remove_regular_file(backup_path, expected=expected_backup)
            except ControllerError as error:
                if error.code == "config_conflict":
                    conflicts = True
                else:
                    failures = True
    if conflicts:
        raise _error(
            "config_conflict",
            "an external edit was preserved and ModelWarden rollback did not overwrite it",
        )
    if failures:
        raise _error("filesystem_error", "ModelWarden Codex setup rollback was incomplete")


def _track_created_backup(
    created_backups: dict[Path, FileSnapshot],
    result: str,
    limit: int,
) -> None:
    backup = _backup_from_result(result)
    if backup is None:
        return
    backup_path = Path(backup)
    created_backups[backup_path] = _snapshot_file(backup_path, limit)


def _backup_snapshot(*paths: Path) -> dict[Path, set[Path]]:
    result: dict[Path, set[Path]] = {}
    for path in paths:
        try:
            result[path] = set(path.parent.glob(f"{path.name}.bak-*"))
        except OSError as exc:
            raise _error("filesystem_error", "managed recovery files are unavailable") from exc
    return result


def _capture_published(published: dict[Path, FileSnapshot], path: Path, limit: int) -> None:
    published[path] = _snapshot_file(path, limit)


def _open_lock(path: Path, *, blocking: bool, deadline: float | None = None) -> int | None:
    _check_deadline(deadline)
    _ensure_directory(path.parent)
    flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags, 0o600)
        metadata = os.fstat(descriptor)
        if not stat.S_ISREG(metadata.st_mode):
            os.close(descriptor)
            raise _error("coordination_error", "refresh lock is not a regular file")
        _set_private_mode(descriptor, 0o600)
    except ControllerError:
        raise
    except OSError as exc:
        raise _error("coordination_error", "refresh lock is unavailable") from exc
    if not blocking:
        try:
            taken = _try_lock(descriptor)
        except OSError as exc:
            os.close(descriptor)
            raise _error("coordination_error", "refresh lock is unavailable") from exc
        if taken:
            # R8-47: verify lock pathname still refers to the same inode we locked.
            try:
                current = os.lstat(path)
            except OSError:
                _unlock(descriptor)
                os.close(descriptor)
                return None
            if current.st_dev != metadata.st_dev or current.st_ino != metadata.st_ino:
                _unlock(descriptor)
                os.close(descriptor)
                return None
            return descriptor
        os.close(descriptor)
        return None
    lock_deadline = time.monotonic() + LOCK_TIMEOUT_SECONDS
    if deadline is not None:
        lock_deadline = min(lock_deadline, deadline)
    while True:
        try:
            taken = _try_lock(descriptor)
        except OSError as exc:
            os.close(descriptor)
            raise _error("coordination_error", "refresh lock is unavailable") from exc
        if taken:
            # R8-47: verify lock pathname still refers to the same inode we locked.
            try:
                current = os.lstat(path)
            except OSError:
                _unlock(descriptor)
                os.close(descriptor)
                raise _error("coordination_error", "refresh lock changed during acquisition") from None
            if current.st_dev != metadata.st_dev or current.st_ino != metadata.st_ino:
                _unlock(descriptor)
                os.close(descriptor)
                if time.monotonic() >= lock_deadline:
                    raise _error("coordination_error", "refresh lock changed during acquisition")
                descriptor = os.open(path, flags, 0o600)
                metadata = os.fstat(descriptor)
                if not stat.S_ISREG(metadata.st_mode):
                    os.close(descriptor)
                    raise _error("coordination_error", "refresh lock is not a regular file")
                _set_private_mode(descriptor, 0o600)
                continue
            return descriptor
        if time.monotonic() >= lock_deadline:
            os.close(descriptor)
            if deadline is not None and time.monotonic() >= deadline:
                raise _error("timeout", "ModelWarden Codex control exceeded its time bound")
            raise _error("busy", "ModelWarden Codex configuration is busy")
        remaining = lock_deadline - time.monotonic()
        time.sleep(min(0.01, max(0.0, remaining)))


def _try_lock(descriptor: int) -> bool:
    """One non-blocking exclusive lock attempt on an open lock file: True when
    taken, False while another holder has it; any other failure raises.

    POSIX: ``flock``. Native Windows: msvcrt's byte-range lock on the file's
    first byte (a regular lock file, never a folder). Which errno Windows
    gives for a lock held elsewhere is taken from the CRT documentation
    (EACCES, or EDEADLOCK for LK_NBLCK) and is still to be measured on Windows
    (Phase 0)."""
    if fcntl is not None:
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return False
        return True
    if msvcrt is None:
        raise OSError(errno.ENOSYS, "no file lock on this platform")
    os.lseek(descriptor, 0, os.SEEK_SET)
    try:
        msvcrt.locking(descriptor, msvcrt.LK_NBLCK, 1)
    except OSError as exc:
        if exc.errno in (errno.EACCES, errno.EDEADLK):
            return False
        raise
    return True


def _unlock(descriptor: int) -> None:
    if fcntl is not None:
        fcntl.flock(descriptor, fcntl.LOCK_UN)
    elif msvcrt is not None:
        os.lseek(descriptor, 0, os.SEEK_SET)
        msvcrt.locking(descriptor, msvcrt.LK_UNLCK, 1)


@contextmanager
def _locked(paths: Paths, *, deadline: float | None = None) -> Iterator[None]:
    descriptor = _open_lock(paths.state_lock, blocking=True, deadline=deadline)
    assert descriptor is not None
    try:
        yield
    finally:
        try:
            _unlock(descriptor)
        finally:
            os.close(descriptor)


def _read_state(
    paths: Paths,
    *,
    required: bool = True,
    migrate: bool = True,
    deadline: float | None = None,
) -> dict[str, Any] | None:
    _check_deadline(deadline)
    raw = _read_bounded(paths.state, MAX_STATE_BYTES, missing_ok=not required)
    if raw is None:
        return None
    _check_deadline(deadline)
    try:
        state = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise _error("state_error", "ModelWarden Codex state is invalid") from exc
    if not isinstance(state, dict):
        raise _error("state_error", "ModelWarden Codex state has an unsupported schema")
    schema_version = state.get("schema_version")
    if schema_version not in {LEGACY_SCHEMA_VERSION, GLOBAL_SCHEMA_VERSION, SCHEMA_VERSION}:
        raise _error("state_error", "ModelWarden Codex state has an unsupported schema")
    state_config = paths.root_config if schema_version in {LEGACY_SCHEMA_VERSION, GLOBAL_SCHEMA_VERSION} else paths.config
    expected = {
        "catalog_path": str(paths.catalog),
        "config_path": str(state_config),
        "credential_path": str(paths.credential),
        "auth_helper_path": str(paths.auth_helper),
    }
    if any(state.get(key) != value for key, value in expected.items()):
        raise _error("state_error", "ModelWarden Codex state paths do not match CODEX_HOME")
    if schema_version == SCHEMA_VERSION:
        if state.get("layout") != "profile":
            raise _error("state_error", "ModelWarden Codex state has an unsupported layout")
        if state.get("profile_path") not in {None, str(paths.config)}:
            raise _error("state_error", "ModelWarden Codex profile path does not match CODEX_HOME")
        if state.get("root_config_path") not in {None, str(paths.root_config)}:
            raise _error("state_error", "ModelWarden Codex root config path does not match CODEX_HOME")
        if state.get("native_cache_path") not in {None, str(paths.native_cache)}:
            raise _error("state_error", "ModelWarden Codex native cache path does not match CODEX_HOME")
        if not isinstance(state.get("active"), bool):
            raise _error("state_error", "ModelWarden Codex active state is invalid")
    if schema_version == LEGACY_SCHEMA_VERSION:
        # Version 1 installations written before catalog integrity was added
        # have no hash. Adopt their existing bounded catalog once, then write
        # explicit version-2 state so every later read is integrity-checked.
        raw_catalog = _read_bounded(paths.catalog, CATALOG.MAX_RESPONSE_BYTES, missing_ok=True)
        if raw_catalog is None:
            raise _error("state_error", "ModelWarden Codex catalog is missing")
        try:
            catalog = json.loads(raw_catalog.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise _error("state_error", "ModelWarden Codex legacy catalog is invalid") from exc
        if not isinstance(catalog, dict) or not isinstance(catalog.get("models"), list):
            raise _error("state_error", "ModelWarden Codex legacy catalog is invalid")
        if "catalog_sha256" not in state:
            state["catalog_sha256"] = hashlib.sha256(raw_catalog).hexdigest()
        elif not isinstance(state["catalog_sha256"], str):
            raise _error("state_error", "ModelWarden Codex catalog integrity state is invalid")
        state["schema_version"] = GLOBAL_SCHEMA_VERSION
        if migrate:
            _check_deadline(deadline)
            _write_state(paths, state)
            _check_deadline(deadline)
    elif "catalog_sha256" not in state or not isinstance(state["catalog_sha256"], str):
        raise _error("state_error", "ModelWarden Codex catalog integrity state is invalid")
    return state


def _encode_state(state: Mapping[str, Any], *, extra_margin: int = 0) -> bytes:
    try:
        content = (json.dumps(state, ensure_ascii=True, indent=2, sort_keys=True) + "\n").encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise _error("state_error", "ModelWarden Codex state could not be encoded") from exc
    if len(content) + extra_margin > MAX_STATE_BYTES:
        raise _error("state_error", "ModelWarden Codex state exceeds its size bound")
    return content


def _write_state(
    paths: Paths,
    state: Mapping[str, Any],
    *,
    expected: FileSnapshot | None = None,
) -> bytes:
    content = _encode_state(state)
    _atomic_private_write(paths.state, content, 0o600, expected=expected)
    return content


def _read_credential_file(path: Path) -> str:
    raw = _read_bounded(path, MAX_CREDENTIAL_BYTES)
    assert raw is not None
    try:
        value = raw.decode("utf-8").strip()
    except UnicodeDecodeError as exc:
        raise _error("credential_error", "client credential file is not UTF-8") from exc
    return _validate_http_bearer(value, "client credential")


def _credential_from_environment(paths: Paths, *, reuse_managed: bool) -> str | None:
    direct = os.environ.get("MODELWARDEN_CLIENT_API_KEY")
    file_name = os.environ.get("MODELWARDEN_CLIENT_API_KEY_FILE")
    if direct and file_name:
        raise _error("credential_error", "client credential has two configured sources")
    if direct is not None:
        return _validate_http_bearer(direct, "client credential")
    if file_name:
        if any(ord(char) < 32 for char in file_name):
            raise _error("credential_error", "client credential file reference is invalid")
        return _read_credential_file(Path(file_name).expanduser().absolute())
    if reuse_managed and _regular_file(paths.credential, missing_ok=True) is not None:
        return _read_credential_file(paths.credential)
    return None


def _provider_base_url(base_url: str) -> str:
    try:
        models_url = CATALOG._models_url(base_url)
    except CATALOG.CatalogError as exc:
        raise _error("configuration_error", str(exc)) from exc
    parsed = urlsplit(models_url)
    path = parsed.path
    if not path.endswith("/models"):
        raise _error("configuration_error", "ModelWarden models URL is invalid")
    return urlunsplit((parsed.scheme, parsed.netloc, path[: -len("/models")], "", ""))


def _fetch_catalog(base_url: str, credential: str | None, timeout: float) -> tuple[dict[str, Any], bytes]:
    if not 0.1 <= timeout <= CATALOG.MAX_TIMEOUT_SECONDS:
        raise _error("configuration_error", "catalog timeout is outside the allowed range")
    try:
        payload, reflected = CATALOG._fetch_payload_with_key(base_url, credential, timeout)
        catalog = CATALOG._validate_payload(payload, reflected)
        rendered = CATALOG._render(catalog)
    except CATALOG.CatalogError as exc:
        raise _error("catalog_error", str(exc)) from exc
    return catalog, rendered


def _deadline_timeout(timeout: float, deadline: float | None) -> float:
    _check_deadline(deadline)
    if deadline is None:
        return timeout
    remaining = deadline - time.monotonic()
    if remaining < 0.1:
        raise _error("timeout", "ModelWarden Codex control exceeded its time bound")
    return min(timeout, remaining)


def _validate_interval(value: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise _error("invalid_arguments", "refresh interval must be an integer")
    if not MIN_REFRESH_INTERVAL_SECONDS <= value <= MAX_REFRESH_INTERVAL_SECONDS:
        raise _error(
            "invalid_arguments",
            f"refresh interval must be {MIN_REFRESH_INTERVAL_SECONDS}-{MAX_REFRESH_INTERVAL_SECONDS} seconds",
        )
    return value


def _selectable(catalog: Mapping[str, Any], model: str, effort: str) -> dict[str, Any]:
    if not isinstance(model, str) or not model.strip() or model != model.strip():
        raise _error("invalid_selection", "model ID is invalid")
    if model.startswith("_") or WILDCARD_RE.search(model):
        raise _error("invalid_selection", "wildcard and private model IDs cannot be selected")
    if not isinstance(effort, str) or not effort.strip() or effort != effort.strip():
        raise _error("invalid_selection", "reasoning effort is invalid")
    if effort not in CATALOG.ALLOWED_REASONING_EFFORTS:
        raise _error("invalid_selection", "reasoning effort is not supported by Codex")
    models = catalog.get("models")
    if not isinstance(models, list):
        raise _error("catalog_error", "managed catalog is invalid")
    selected = next((item for item in models if isinstance(item, dict) and item.get("slug") == model), None)
    if selected is None:
        raise _error("invalid_selection", "model is not present in ModelWarden's current catalog")
    levels = selected.get("supported_reasoning_levels")
    supported = {
        item.get("effort")
        for item in levels
        if isinstance(levels, list) and isinstance(item, dict) and isinstance(item.get("effort"), str)
    } if isinstance(levels, list) else set()
    if effort not in supported:
        raise _error("invalid_selection", "reasoning effort is not supported by the selected model")
    # Preserve the literal advertised label.  In particular, ``ultra`` is a
    # Codex metadata/orchestration choice when present; xhigh and max remain
    # separate API efforts and no alias is inferred here.  The Codex/provider
    # request path is responsible for translating Ultra before the wire.
    return selected


def _toml_string(value: str) -> str:
    return json.dumps(value, ensure_ascii=True)


def _parse_config(content: str) -> dict[str, Any]:
    try:
        value = tomllib.loads(content)
    except tomllib.TOMLDecodeError as exc:
        raise _error("config_error", "Codex config.toml is not valid TOML") from exc
    if not isinstance(value, dict):
        raise _error("config_error", "Codex config.toml is invalid")
    return value


def _toml_lines(text: str) -> list[TomlLine]:
    """Return physical TOML lines with string/container lexical context.

    Codex configuration is parsed with tomllib before this scanner is used.
    The extra lexical pass exists only to keep edits and managed-marker lookup
    outside multiline strings and multiline arrays/inline tables while
    preserving all unrelated source formatting.
    """

    records: list[TomlLine] = []
    string_mode: str | None = None
    square_depth = 0
    curly_depth = 0
    offset = 0
    for line in text.splitlines(keepends=True):
        neutral_start = string_mode is None and square_depth == 0 and curly_depth == 0
        index = 0
        while index < len(line):
            char = line[index]
            if string_mode == "basic":
                if char == "\\":
                    index += 2
                    continue
                if char == '"':
                    string_mode = None
                index += 1
                continue
            if string_mode == "literal":
                if char == "'":
                    string_mode = None
                index += 1
                continue
            if string_mode in {"multiline_basic", "multiline_literal"}:
                quote = '"' if string_mode == "multiline_basic" else "'"
                if string_mode == "multiline_basic" and char == "\\":
                    index += 2
                    continue
                if line.startswith(quote * 3, index):
                    while index < len(line) and line[index] == quote:
                        index += 1
                    string_mode = None
                    continue
                index += 1
                continue
            if char == "#":
                break
            if line.startswith('"""', index):
                string_mode = "multiline_basic"
                index += 3
                continue
            if line.startswith("'''", index):
                string_mode = "multiline_literal"
                index += 3
                continue
            if char == '"':
                string_mode = "basic"
            elif char == "'":
                string_mode = "literal"
            elif char == "[":
                square_depth += 1
            elif char == "]" and square_depth:
                square_depth -= 1
            elif char == "{":
                curly_depth += 1
            elif char == "}" and curly_depth:
                curly_depth -= 1
            index += 1
        if string_mode in {"basic", "literal"}:
            # A valid TOML single-line string cannot cross a physical newline.
            string_mode = None
        end = offset + len(line)
        records.append(
            TomlLine(
                start=offset,
                end=end,
                text=line,
                neutral_start=neutral_start,
                neutral_end=string_mode is None and square_depth == 0 and curly_depth == 0,
            )
        )
        offset = end
    return records


def _append_toml_section(base: str, section: str) -> str:
    """Append a non-empty TOML section with clean blank-line separation."""

    if not section:
        return base
    if not base:
        return section
    separator = (
        ""
        if base.endswith("\n\n") or base.endswith("\r\n\r\n")
        else ("\n" if base.endswith("\n") else "\n\n")
    )
    return base + separator + section


def _evacuate_foreign_tables(
    block: str,
    begin_marker: str,
    end_marker: str,
    is_managed_header: Callable[[tuple[str, ...]], bool],
) -> tuple[str, str]:
    """Split foreign TOML tables placed inside a managed fence out of that fence.

    Lines before the first TOML table header stay inside ``managed_body`` so
    managed top-level lines and hand-damaged block checks behave unchanged.
    """

    records = _toml_lines(block)
    if len(records) < 2:
        return block, ""
    if records[0].text.rstrip("\r\n") != begin_marker or records[-1].text.rstrip("\r\n") != end_marker:
        return block, ""

    managed_body: list[str] = []
    foreign_body: list[str] = []
    in_foreign = False
    for record in records[1:-1]:
        segments = _header_segments(record)
        if segments is not None:
            in_foreign = not is_managed_header(segments)
        if in_foreign:
            foreign_body.append(record.text)
        else:
            managed_body.append(record.text)

    if not foreign_body:
        return block, ""
    foreign_text = "".join(foreign_body).strip("\r\n")
    if foreign_text:
        foreign_text += "\n"
    managed_block = records[0].text + "".join(managed_body) + records[-1].text
    return managed_block, foreign_text


def _managed_block(text: str) -> tuple[str, str | None]:
    records = _toml_lines(text)
    starts = [
        record.start
        for record in records
        if record.neutral_start and record.text.rstrip("\r\n") == BEGIN_MARKER
    ]
    ends = [
        record.end
        for record in records
        if record.neutral_start and record.text.rstrip("\r\n") == END_MARKER
    ]
    if not starts and not ends:
        return text, None
    if len(starts) != 1 or len(ends) != 1 or ends[0] <= starts[0]:
        raise _error("config_conflict", "Codex config has malformed ModelWarden managed markers")
    start = starts[0]
    end = ends[0]
    block, foreign = _evacuate_foreign_tables(
        text[start:end],
        BEGIN_MARKER,
        END_MARKER,
        lambda segs: len(segs) >= 2 and segs[0] == "model_providers" and segs[1] == PROVIDER_ID,
    )
    return _append_toml_section(text[:start] + text[end:], foreign), block


def _active_marker_block(text: str) -> str | None:
    """Return the exact managed block when markers are still intact.

    Codex may rewrite comments while preserving the parsed configuration.  A
    malformed or partially retained marker pair therefore cannot be used as
    the ownership oracle for an already active root; the semantic provider
    table below remains the authoritative check in that case.
    """

    try:
        return _managed_block(text)[1]
    except ControllerError as error:
        if error.code == "config_conflict":
            return None
        raise


def _managed_provider_table(parsed: Mapping[str, Any]) -> dict[str, Any]:
    """Return the complete parsed ModelWarden provider table."""

    providers = parsed.get("model_providers")
    provider = providers.get(PROVIDER_ID) if isinstance(providers, dict) else None
    if not isinstance(provider, dict):
        raise _error("config_conflict", "Codex ModelWarden provider table is missing")
    return provider


def _toml_values_equal(left: Any, right: Any) -> bool:
    """Compare TOML values recursively without Python's bool/number coercion."""

    if type(left) is not type(right):
        return False
    if isinstance(left, dict):
        return left.keys() == right.keys() and all(
            _toml_values_equal(left[key], right[key]) for key in left
        )
    if isinstance(left, list):
        return len(left) == len(right) and all(
            _toml_values_equal(left_value, right_value)
            for left_value, right_value in zip(left, right)
        )
    return left == right


def _header_segments(record: TomlLine) -> tuple[str, ...] | None:
    """Parse a TOML table header without mistaking quoted brackets for syntax."""

    if not record.neutral_start:
        return None
    source = record.text.rstrip("\r\n")
    index = 0
    while index < len(source) and source[index] in " \t":
        index += 1
    if index >= len(source) or source[index] != "[":
        return None
    if source.startswith("[[", index):
        closing = "]]"
        index += 2
    else:
        closing = "]"
        index += 1

    segments: list[str] = []
    bare_key_chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-"
    while True:
        while index < len(source) and source[index] in " \t":
            index += 1
        if source.startswith(closing, index):
            index += len(closing)
            while index < len(source) and source[index] in " \t":
                index += 1
            if index < len(source) and source[index] != "#":
                return None
            return tuple(segments) if segments else None
        if index >= len(source):
            return None

        if source[index] in {'"', "'"}:
            quote = source[index]
            key_start = index
            index += 1
            while index < len(source):
                char = source[index]
                if quote == '"' and char == "\\":
                    index += 2
                    continue
                index += 1
                if char == quote:
                    break
            else:
                return None
            raw_key = source[key_start:index]
            try:
                parsed_key = tomllib.loads(f"_modelwarden_key = {raw_key}\n")["_modelwarden_key"]
            except (KeyError, tomllib.TOMLDecodeError):
                return None
            if not isinstance(parsed_key, str):
                return None
            segments.append(parsed_key)
        else:
            key_start = index
            while index < len(source) and source[index] in bare_key_chars:
                index += 1
            if index == key_start:
                return None
            segments.append(source[key_start:index])

        while index < len(source) and source[index] in " \t":
            index += 1
        if index < len(source) and source[index] == ".":
            index += 1
            continue
        if source.startswith(closing, index):
            continue
        return None


def _strip_managed_marker_lines(text: str) -> str:
    """Remove ModelWarden marker comments while retaining every other line."""

    edits: list[tuple[int, int]] = []
    for record in _toml_lines(text):
        stripped = record.text.strip()
        if record.neutral_start and stripped in {BEGIN_MARKER, END_MARKER}:
            edits.append((record.start, record.end))
    for start, end in reversed(edits):
        text = text[:start] + text[end:]
    return text


def _strip_managed_provider_table(text: str) -> str:
    """Remove the provider table and its nested tables from root TOML.

    This is deliberately source-preserving.  The next TOML table header ends
    the owned section, so unrelated providers, comments, and root settings
    remain byte-for-byte intact wherever the source format permits it.
    """

    records = _toml_lines(text)
    start: TomlLine | None = None
    start_index = 0
    for index, record in enumerate(records):
        segments = _header_segments(record)
        if segments is not None and len(segments) >= 2 and segments[:2] == ("model_providers", PROVIDER_ID):
            start = record
            start_index = index
            break
    if start is None:
        return text
    end = len(text)
    for record in records[start_index + 1 :]:
        if not record.neutral_start or re.match(r"^[ \t]*\[", record.text) is None:
            continue
        segments = _header_segments(record)
        if segments is None:
            raise _error("config_conflict", "Codex config has an unsupported table header source form")
        if segments[:2] != ("model_providers", PROVIDER_ID):
            end = record.start
            break
    return text[: start.start] + text[end:]


def _strip_active_provider(text: str) -> str:
    """Remove active provider syntax after semantic ownership was verified."""

    stripped = _strip_managed_marker_lines(text)
    stripped = _strip_managed_provider_table(stripped)
    parsed = _parse_config(stripped)
    providers = parsed.get("model_providers")
    if isinstance(providers, dict) and PROVIDER_ID in providers:
        raise _error("config_conflict", "Codex ModelWarden provider uses an unsupported source form")
    return stripped


def _machine_host() -> str | None:
    """This machine's host name as the OS reports it, when it is a valid header value."""
    try:
        name = socket.gethostname().strip()
    except OSError:
        return None
    if not name or len(name.encode("utf-8")) > HOST_IDENTITY_MAX_BYTES or not all(" " <= c <= "~" for c in name):
        return None
    return name


def _send_host_identity(paths: Paths) -> bool:
    """The hook's opt-out applies to routed calls too: ``MODELWARDEN_HOOKS_SEND_HOST_IDENTITY``
    or ``"send_host_identity": false`` in ``modelwarden/hooks.json``. An unreadable
    hooks state omits the host."""
    if (os.environ.get("MODELWARDEN_HOOKS_SEND_HOST_IDENTITY") or "").strip().lower() in HOST_IDENTITY_FALSE_VALUES:
        return False
    try:
        state = _read_hooks_state(paths)
    except ControllerError:
        return False
    return state is None or state.get("send_host_identity") is not False


def _routed_identity_headers(paths: Paths) -> dict[str, str]:
    """The display-only identity headers a new provider block carries."""
    headers = {ROUTED_CLIENT_HEADER: ROUTED_CLIENT_LABEL}
    if _send_host_identity(paths):
        host = _machine_host()
        if host is not None:
            headers[ROUTED_HOST_HEADER] = host
    return headers


def _recorded_identity_headers(parsed: Mapping[str, Any]) -> dict[str, str]:
    """The identity headers the current managed provider table carries (none before 0.4.4)."""
    providers = parsed.get("model_providers")
    provider = providers.get(PROVIDER_ID) if isinstance(providers, dict) else None
    headers = provider.get("http_headers") if isinstance(provider, dict) else None
    if not isinstance(headers, dict):
        return {}
    return {
        name: value
        for name, value in headers.items()
        if name in (ROUTED_CLIENT_HEADER, ROUTED_HOST_HEADER) and isinstance(value, str)
    }


def _provider_block(
    paths: Paths,
    base_url: str,
    auth_enabled: bool,
    interval: int,
    identity_headers: Mapping[str, str] | None = None,
) -> str:
    lines = [
        BEGIN_MARKER,
        f"[model_providers.{PROVIDER_ID}]",
        'name = "ModelWarden"',
        f"base_url = {_toml_string(_provider_base_url(base_url))}",
        'wire_api = "responses"',
        "supports_websockets = false",
        "requires_openai_auth = false",
    ]
    if identity_headers:
        pairs = ", ".join(
            f"{_toml_string(name)} = {_toml_string(value)}" for name, value in identity_headers.items()
        )
        lines.append(f"http_headers = {{ {pairs} }}")
    if auth_enabled:
        lines.extend(
            [
                "",
                f"[model_providers.{PROVIDER_ID}.auth]",
                f"command = {_toml_string(str(paths.auth_helper))}",
                "args = []",
                "timeout_ms = 5000",
                f"refresh_interval_ms = {interval * 1000}",
            ]
        )
    lines.append(END_MARKER)
    return "\n".join(lines) + "\n"


def _append_provider_block(text: str, block: str) -> str:
    """Append a managed provider block while retaining source formatting."""

    updated = text
    if updated and not updated.endswith("\n"):
        updated += "\n"
    if updated and not updated.endswith("\n\n"):
        updated += "\n"
    return updated + block.lstrip("\n")


DELETE = object()


def _set_root_values(text: str, changes: Mapping[str, str | object]) -> str:
    parsed_before = _parse_config(text)
    records = _toml_lines(text)
    table_start = next(
        (
            record.start
            for record in records
            if record.neutral_start and re.match(r"^[ \t]*\[", record.text)
        ),
        len(text),
    )
    edits: list[tuple[int, int, str]] = []
    insertions: list[str] = []
    for key, value in changes.items():
        pattern = re.compile(
            rf"^[ \t]*(?:{re.escape(key)}|\"{re.escape(key)}\"|'{re.escape(key)}')[ \t]*="
        )
        matches = [
            (index, record)
            for index, record in enumerate(records)
            if record.start < table_start and record.neutral_start and pattern.match(record.text)
        ]
        if len(matches) > 1:
            raise _error("config_conflict", f"Codex config contains duplicate {key} settings")
        replacement = None if value is DELETE else f"{key} = {_toml_string(str(value))}\n"
        if matches:
            index, record = matches[0]
            end = record.end
            while not records[index].neutral_end:
                index += 1
                if index >= len(records):
                    raise _error("config_conflict", f"Codex {key} setting has an unsupported source form")
                end = records[index].end
            edits.append((record.start, end, replacement or ""))
        elif replacement is not None:
            if key in parsed_before:
                raise _error("config_conflict", f"Codex {key} setting has an unsupported source form")
            insertions.append(replacement)
    edits.sort(key=lambda item: item[0])
    root_parts: list[str] = []
    position = 0
    for start, end, replacement in edits:
        if start < position or end > table_start:
            raise _error("config_conflict", "Codex managed settings overlap unexpectedly")
        root_parts.extend((text[position:start], replacement))
        position = end
    root_parts.append(text[position:table_start])
    root = "".join(root_parts)
    if insertions:
        if root and not root.endswith("\n"):
            root += "\n"
        root += "".join(insertions)
        if table_start < len(text) and not root.endswith("\n\n"):
            root += "\n"
    updated = root + text[table_start:]
    reparsed = _parse_config(updated)
    for key, value in changes.items():
        if value is DELETE:
            if key in reparsed:
                raise _error("config_error", f"Codex {key} setting could not be removed")
        elif reparsed.get(key) != str(value):
            raise _error("config_error", f"Codex {key} setting could not be updated")
    return updated


def _read_config(paths: Paths, path: Path | None = None) -> tuple[bytes, str, dict[str, Any]]:
    target = paths.config if path is None else path
    raw = _read_bounded(target, 4 * 1024 * 1024, missing_ok=True) or b""
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise _error("config_error", "Codex configuration is not UTF-8") from exc
    return raw, text, _parse_config(text)


def _require_config_unchanged(paths: Paths, expected: bytes) -> None:
    """Refuse a detected external config edit immediately before replacement.

    The plugin lock coordinates plugin instances, but Codex and the user do
    not share that lock.  Re-reading the bounded source just before the first
    write closes the long read/fetch/render window without pretending POSIX
    replacement is a cross-process compare-and-swap operation.
    """

    current = _read_bounded(paths.config, 4 * 1024 * 1024, missing_ok=True) or b""
    if current != expected:
        raise _error(
            "config_conflict",
            "Codex config changed while the ModelWarden update was being prepared; retry the request",
        )


def _require_path_unchanged(path: Path, expected: bytes) -> None:
    """Check an explicitly selected configuration path before publication."""

    current = _read_bounded(path, 4 * 1024 * 1024, missing_ok=True) or b""
    if current != expected:
        raise _error(
            "config_conflict",
            "Codex configuration changed while the ModelWarden update was being prepared; retry the request",
        )


def _original_values(parsed: Mapping[str, Any]) -> dict[str, dict[str, Any]]:
    result: dict[str, dict[str, Any]] = {}
    for key in MANAGED_KEYS:
        if key in parsed:
            value = parsed[key]
            if not isinstance(value, str):
                raise _error("config_error", f"Codex {key} setting is not a string")
            result[key] = {"present": True, "value": value}
        else:
            result[key] = {"present": False, "value": None}
    return result


def _validate_original_values(value: Any) -> dict[str, dict[str, Any]]:
    if not isinstance(value, dict) or set(value) != set(MANAGED_KEYS):
        raise _error("state_error", "ModelWarden Codex activation restore state is invalid")
    result: dict[str, dict[str, Any]] = {}
    for key in MANAGED_KEYS:
        original = value.get(key)
        if not isinstance(original, dict) or set(original) != {"present", "value"}:
            raise _error("state_error", "ModelWarden Codex activation restore state is invalid")
        present = original.get("present")
        original_value = original.get("value")
        if not isinstance(present, bool) or (present and not isinstance(original_value, str)):
            raise _error("state_error", "ModelWarden Codex activation restore state is invalid")
        if not present and original_value is not None:
            raise _error("state_error", "ModelWarden Codex activation restore state is invalid")
        result[key] = {"present": present, "value": original_value}
    return result


def _decode_root_snapshot(activation: Mapping[str, Any]) -> FileSnapshot:
    existed = activation.get("original_root_existed")
    mode = activation.get("original_root_mode")
    encoded = activation.get("original_root_b64")
    if not isinstance(existed, bool) or not isinstance(mode, int) or isinstance(mode, bool) or not 0 <= mode <= 0o777:
        raise _error("state_error", "ModelWarden Codex original root snapshot is invalid")
    if not isinstance(encoded, str):
        raise _error("state_error", "ModelWarden Codex original root snapshot is unavailable")
    try:
        content = base64.b64decode(encoded.encode("ascii"), validate=True)
    except (UnicodeEncodeError, ValueError):
        raise _error("state_error", "ModelWarden Codex original root snapshot is invalid") from None
    if len(content) > 4 * 1024 * 1024:
        raise _error("state_error", "ModelWarden Codex original root snapshot exceeds its size bound")
    if not existed and content:
        raise _error("state_error", "ModelWarden Codex original root snapshot is invalid")
    if existed:
        try:
            _parse_config(content.decode("utf-8"))
        except UnicodeDecodeError as exc:
            raise _error("state_error", "ModelWarden Codex original root snapshot is invalid") from exc
    expected_hash = activation.get("original_root_sha256")
    if (
        not isinstance(expected_hash, str)
        or not SHA256_HEX_RE.match(expected_hash)
        or hashlib.sha256(content).hexdigest() != expected_hash
    ):
        raise _error("state_error", "ModelWarden Codex original root snapshot integrity is invalid")
    return FileSnapshot(existed=existed, content=content, mode=mode)


def _snapshot_activation(
    snapshot: FileSnapshot,
    *,
    active_content: bytes,
    active_mode: int,
    managed: Mapping[str, Any],
    provider_block: str,
    original_values: Mapping[str, Any],
    original_provider_block: str | None,
) -> dict[str, Any]:
    return {
        "managed": dict(managed),
        "provider_block_sha256": hashlib.sha256(provider_block.encode("utf-8")).hexdigest(),
        "original": _validate_original_values(dict(original_values)),
        "original_provider_block": original_provider_block,
        "original_root_existed": snapshot.existed,
        "original_root_mode": snapshot.mode,
        "original_root_b64": base64.b64encode(snapshot.content).decode("ascii"),
        "original_root_sha256": hashlib.sha256(snapshot.content).hexdigest(),
        "active_root_sha256": hashlib.sha256(active_content).hexdigest(),
        "active_root_mode": active_mode,
    }


def _config_for_setup(
    paths: Paths,
    text: str,
    parsed: Mapping[str, Any],
    previous_state: Mapping[str, Any] | None,
    *,
    base_url: str,
    model: str,
    effort: str,
    auth_enabled: bool,
    interval: int,
) -> tuple[bytes, dict[str, dict[str, Any]], dict[str, str], str]:
    without_block, old_block = _managed_block(text)
    providers = parsed.get("model_providers", {})
    existing_provider = providers.get(PROVIDER_ID) if isinstance(providers, dict) else None
    if previous_state is None:
        if old_block is not None or existing_provider is not None:
            raise _error("config_conflict", "Codex already has an unmanaged modelwarden provider")
        originals = _original_values(parsed)
    else:
        if old_block is None:
            raise _error("config_conflict", "the managed ModelWarden provider block is missing")
        expected_hash = previous_state.get("provider_block_sha256")
        if not isinstance(expected_hash, str) or hashlib.sha256(old_block.encode("utf-8")).hexdigest() != expected_hash:
            raise _error("config_conflict", "the managed ModelWarden provider block was edited outside the plugin")
        originals_value = previous_state.get("original")
        originals = _validate_original_values(originals_value)
        if parsed.get("model_provider") != PROVIDER_ID or parsed.get("model_catalog_json") != str(paths.catalog):
            raise _error("config_conflict", "Codex ModelWarden provider or catalog selection was changed outside the plugin")
    managed = {
        "model": model,
        "model_provider": PROVIDER_ID,
        "model_reasoning_effort": effort,
        "model_catalog_json": str(paths.catalog),
    }
    updated = _set_root_values(without_block, managed)
    if previous_state is not None and previous_state.get("active") is True:
        # The active root holds a copy of the activated provider table, which
        # must stay equal to the profile's: keep the recorded identity headers.
        # Deactivate, set up and activate again to refresh them.
        identity_headers = _recorded_identity_headers(parsed)
    else:
        identity_headers = _routed_identity_headers(paths)
    block = _provider_block(paths, base_url, auth_enabled, interval, identity_headers)
    updated = _append_provider_block(updated, block)
    reparsed = _parse_config(updated)
    if any(reparsed.get(key) != value for key, value in managed.items()):
        raise _error("config_error", "managed Codex settings could not be installed")
    return updated.encode("utf-8"), originals, managed, block


def _write_config(
    paths: Paths,
    rendered: bytes,
    *,
    expected: FileSnapshot | None = None,
) -> str:
    try:
        return CATALOG._write_atomic(
            paths.config,
            rendered,
            expected=expected.destination_token() if expected is not None else None,
            expected_exists=expected.existed if expected is not None else None,
            max_bytes=MAX_CONFIG_BYTES,
        )
    except CATALOG.CatalogError as exc:
        raise _error("filesystem_error", str(exc)) from exc


AUTH_HELPER = b"""#!/usr/bin/env python3
from pathlib import Path
import os
import stat
import sys

path = Path(__file__).resolve().parent.parent / "client-api-key"
try:
    metadata = os.lstat(path)
    if not stat.S_ISREG(metadata.st_mode):
        raise OSError
    descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    try:
        raw = os.read(descriptor, 16385)
    finally:
        os.close(descriptor)
    value = raw.decode("utf-8").strip()
    encoded = value.encode("ascii")
    if not value or len(encoded) > 16384 or any(byte <= 0x20 or byte == 0x7f for byte in encoded):
        raise ValueError
except (OSError, UnicodeDecodeError, UnicodeEncodeError, ValueError):
    print("ModelWarden client credential is unavailable", file=sys.stderr)
    raise SystemExit(1)
sys.stdout.write(value + "\\n")
"""


def _write_catalog(
    paths: Paths,
    rendered: bytes,
    *,
    expected: FileSnapshot | None = None,
) -> str:
    try:
        return CATALOG._write_atomic(
            paths.catalog,
            rendered,
            expected=expected.destination_token() if expected is not None else None,
            expected_exists=expected.existed if expected is not None else None,
            max_bytes=CATALOG.MAX_RESPONSE_BYTES,
        )
    except CATALOG.CatalogError as exc:
        raise _error("filesystem_error", str(exc)) from exc


def _base_state(
    paths: Paths,
    *,
    base_url: str,
    interval: int,
    model: str,
    effort: str,
    originals: Mapping[str, Any],
    managed: Mapping[str, str],
    block: str,
    auth_enabled: bool,
    rendered_catalog: bytes,
    rendered_config: bytes,
    owned_backups: list[str] | None = None,
) -> dict[str, Any]:
    return {
        "schema_version": SCHEMA_VERSION,
        "layout": "profile",
        "base_url": base_url,
        "provider_base_url": _provider_base_url(base_url),
        "refresh_interval_seconds": interval,
        "last_refresh_attempt_unix": int(time.time()),
        "last_refresh_success_unix": int(time.time()),
        "last_refresh_error": None,
        "selected_model": model,
        "selected_effort": effort,
        "auth_enabled": auth_enabled,
        "catalog_path": str(paths.catalog),
        "config_path": str(paths.config),
        "profile_path": str(paths.config),
        "root_config_path": str(paths.root_config),
        "native_cache_path": str(paths.native_cache),
        "credential_path": str(paths.credential),
        "auth_helper_path": str(paths.auth_helper),
        "original": originals,
        "managed": dict(managed),
        "provider_block_sha256": hashlib.sha256(block.encode("utf-8")).hexdigest(),
        "catalog_sha256": hashlib.sha256(rendered_catalog).hexdigest(),
        "profile_sha256": hashlib.sha256(rendered_config).hexdigest(),
        "active": False,
        "activation": None,
        "owned_backups": list(owned_backups or []),
    }


def _backup_from_result(result: str) -> str | None:
    marker = "; backup: "
    if marker not in result:
        return None
    value = result.rsplit(marker, 1)[1].strip()
    return value if value else None


def _record_owned_backup(state: dict[str, Any], result: str) -> None:
    value = _backup_from_result(result)
    if value is None:
        return
    existing = state.get("owned_backups")
    backups = list(existing) if isinstance(existing, list) else []
    if value not in backups:
        backups.append(value)
    state["owned_backups"] = backups


def _owned_backup_paths(paths: Paths, state: Mapping[str, Any]) -> list[Path]:
    values = state.get("owned_backups", [])
    if not isinstance(values, list):
        raise _error("state_error", "ModelWarden Codex backup ownership state is invalid")
    targets = {
        paths.config.name: paths.config.parent,
        paths.root_config.name: paths.root_config.parent,
        paths.catalog.name: paths.catalog.parent,
    }
    result: list[Path] = []
    for value in values:
        if not isinstance(value, str):
            raise _error("state_error", "ModelWarden Codex backup ownership state is invalid")
        candidate = Path(value)
        if not candidate.is_absolute() or candidate.parent not in set(targets.values()):
            raise _error("state_error", "ModelWarden Codex backup ownership state is invalid")
        target = next(
            (
                name
                for name, parent in targets.items()
                if parent == candidate.parent and candidate.name.startswith(f"{name}.bak-")
            ),
            None,
        )
        if target is None:
            raise _error("state_error", "ModelWarden Codex backup ownership state is invalid")
        if candidate not in result:
            result.append(candidate)
    return result


def _write_config_path(
    path: Path,
    rendered: bytes,
    *,
    expected: FileSnapshot | None = None,
    mode: int | None = None,
) -> str:
    """Atomically publish a Codex config/profile using the catalog writer.

    On native Windows a folder cannot be locked, so the catalog writer's folder lock is skipped; the
    one config writer allowed there (hooks_mode proxy) runs under the controller's state lock.
    """

    try:
        return CATALOG._write_atomic(
            path,
            rendered,
            expected=expected.destination_token() if expected is not None else None,
            expected_exists=expected.existed if expected is not None else None,
            mode=mode,
            directory_lock=not _on_windows(),
            max_bytes=MAX_CONFIG_BYTES,
        )
    except CATALOG.CatalogError as exc:
        raise _error("filesystem_error", str(exc)) from exc


def _legacy_global_state_valid(
    paths: Paths,
    state: Mapping[str, Any],
) -> tuple[bytes, str, dict[str, Any], str, dict[str, Any]]:
    """Validate ownership of a schema-v2 global install before migration.

    Migration is deliberately strict.  A root config that no longer contains
    exactly the state-recorded managed values is external state, even if the
    provider marker still exists.  Refusing such a state avoids producing a
    profile that disagrees with the active global configuration.
    """

    if state.get("schema_version") not in {LEGACY_SCHEMA_VERSION, GLOBAL_SCHEMA_VERSION}:
        raise _error("state_error", "ModelWarden Codex state is not a legacy global installation")
    raw, text, parsed = _read_config(paths, paths.root_config)
    without_block, block = _managed_block(text)
    expected_hash = state.get("provider_block_sha256")
    if (
        block is None
        or not isinstance(expected_hash, str)
        or hashlib.sha256(block.encode("utf-8")).hexdigest() != expected_hash
    ):
        raise _error("config_conflict", "the legacy ModelWarden provider block was edited outside the plugin")
    managed = state.get("managed")
    if (
        not isinstance(managed, dict)
        or set(managed) != set(MANAGED_KEYS)
        or any(not isinstance(key, str) or not isinstance(value, str) for key, value in managed.items())
    ):
        raise _error("state_error", "legacy ModelWarden managed settings are invalid")
    for key in MANAGED_KEYS:
        if parsed.get(key) != managed.get(key):
            raise _error("config_conflict", "legacy ModelWarden root settings were edited outside the plugin")
    activation = state.get("activation")
    if not isinstance(activation, dict):
        raise _error("state_error", "legacy ModelWarden activation restore state is unavailable")
    original_root = _decode_root_snapshot(activation)
    original_values = activation.get("original")
    if original_values is None:
        if not original_root.existed:
            original_values = _original_values({})
        else:
            try:
                original_values = _original_values(_parse_config(original_root.content.decode("utf-8")))
            except UnicodeDecodeError as exc:
                raise _error("state_error", "legacy ModelWarden activation restore state is invalid") from exc
    normalized_originals = _validate_original_values(original_values)
    original_provider_block = activation.get("original_provider_block")
    if original_provider_block is not None and not isinstance(original_provider_block, str):
        raise _error("state_error", "legacy ModelWarden original provider block is invalid")
    active_root_hash = activation.get("active_root_sha256")
    if not isinstance(active_root_hash, str) or hashlib.sha256(raw).hexdigest() != active_root_hash:
        raise _error("config_conflict", "legacy ModelWarden root configuration was edited outside the plugin")
    active_root_mode = activation.get("active_root_mode")
    if not isinstance(active_root_mode, int) or isinstance(active_root_mode, bool) or not 0 <= active_root_mode <= 0o777:
        raise _error("state_error", "legacy ModelWarden active root mode is invalid")
    current_mode = stat.S_IMODE(_regular_file(paths.root_config).st_mode)  # type: ignore[union-attr]
    if current_mode != active_root_mode:
        raise _error("config_conflict", "legacy ModelWarden root mode was edited outside the plugin")
    restored_activation = dict(activation)
    restored_activation["original"] = normalized_originals
    restored_activation["original_root_existed"] = original_root.existed
    restored_activation["original_root_mode"] = original_root.mode
    restored_activation["original_root_b64"] = base64.b64encode(original_root.content).decode("ascii")
    restored_activation["original_root_sha256"] = hashlib.sha256(original_root.content).hexdigest()
    restored_activation["active_root_sha256"] = active_root_hash
    restored_activation["active_root_mode"] = active_root_mode
    catalog = _load_catalog_file(paths, state)
    return raw, without_block, catalog, block, restored_activation


def _migrate_global_locked(paths: Paths, state: dict[str, Any], *, deadline: float | None = None) -> dict[str, Any]:
    """Adopt a verified schema-v2 global install into the private profile.

    The active root remains byte-identical during adoption.  The generated
    profile mirrors the verified managed values and the state records that the
    root is currently active, allowing an explicit deactivate/uninstall to
    restore the legacy snapshot later.
    """

    _check_deadline(deadline)
    raw_root, without_block, _catalog, block, legacy_activation = _legacy_global_state_valid(paths, state)
    if _regular_file(paths.config, missing_ok=True) is not None:
        raise _error("config_conflict", "ModelWarden profile already exists and cannot be adopted safely")
    managed = state.get("managed")
    assert isinstance(managed, dict)
    profile_text = _set_root_values("", managed)
    profile_text = _append_provider_block(profile_text, block)
    rendered_profile = profile_text.encode("utf-8")
    snapshots = {
        paths.config: _snapshot_file(paths.config, 4 * 1024 * 1024),
        paths.state: _snapshot_file(paths.state, MAX_STATE_BYTES),
    }
    backups = _backup_snapshot(paths.config)
    # The root is not being written, but retaining its exact identity in state
    # gives deactivate a diagnostic if a user edits it while adoption runs.
    _require_path_unchanged(paths.root_config, raw_root)
    published: dict[Path, FileSnapshot] = {}
    try:
        _check_deadline(deadline)
        profile_result = _write_config(paths, rendered_profile, expected=snapshots[paths.config])
        _capture_published(published, paths.config, 4 * 1024 * 1024)
        state = dict(state)
        state.update(
            {
                "schema_version": SCHEMA_VERSION,
                "layout": "profile",
                "config_path": str(paths.config),
                "profile_path": str(paths.config),
                "root_config_path": str(paths.root_config),
                "native_cache_path": str(paths.native_cache),
                "profile_sha256": hashlib.sha256(rendered_profile).hexdigest(),
                "active": True,
                "activation": {
                    "managed": dict(managed),
                    "provider_block_sha256": hashlib.sha256(block.encode("utf-8")).hexdigest(),
                    "original": legacy_activation["original"],
                    "original_provider_block": legacy_activation.get("original_provider_block"),
                    "original_root_existed": legacy_activation["original_root_existed"],
                    "original_root_mode": legacy_activation["original_root_mode"],
                    "original_root_b64": legacy_activation["original_root_b64"],
                    "original_root_sha256": legacy_activation["original_root_sha256"],
                    "active_root_sha256": hashlib.sha256(raw_root).hexdigest(),
                    "active_root_mode": legacy_activation["active_root_mode"],
                },
                "migration": {"from_schema_version": GLOBAL_SCHEMA_VERSION, "root_sha256": hashlib.sha256(raw_root).hexdigest()},
            }
        )
        _record_owned_backup(state, profile_result)
        _write_state(paths, state, expected=snapshots[paths.state])
        _capture_published(published, paths.state, MAX_STATE_BYTES)
        _check_deadline(deadline)
    except ControllerError as original_error:
        try:
            _restore_snapshots(
                snapshots,
                preserve_backups=backups,
                published=published,
            )
        except ControllerError as rollback_error:
            raise rollback_error from original_error
        raise
    return state


def _profile_state_valid(paths: Paths, state: Mapping[str, Any]) -> tuple[bytes, str, dict[str, Any], str]:
    """Read a profile and verify all plugin-owned identity fields."""

    raw, text, parsed = _read_config(paths)
    expected_profile_hash = state.get("profile_sha256")
    if not isinstance(expected_profile_hash, str) or hashlib.sha256(raw).hexdigest() != expected_profile_hash:
        raise _error("config_conflict", "the managed ModelWarden profile was edited outside the plugin")
    without_block, block = _managed_block(text)
    expected_block_hash = state.get("provider_block_sha256")
    if (
        block is None
        or not isinstance(expected_block_hash, str)
        or hashlib.sha256(block.encode("utf-8")).hexdigest() != expected_block_hash
    ):
        raise _error("config_conflict", "the managed ModelWarden profile provider block was edited outside the plugin")
    managed = state.get("managed")
    if not isinstance(managed, dict) or set(managed) != set(MANAGED_KEYS):
        raise _error("state_error", "ModelWarden Codex managed settings are invalid")
    for key in MANAGED_KEYS:
        if parsed.get(key) != managed.get(key):
            raise _error("config_conflict", "the managed ModelWarden profile settings were edited outside the plugin")
    _validate_original_values(state.get("original"))
    if parsed.get("model_provider") != PROVIDER_ID or parsed.get("model_catalog_json") != str(paths.catalog):
        raise _error("config_conflict", "the managed ModelWarden profile provider or catalog was changed outside the plugin")
    return raw, without_block, parsed, block


def setup(
    *,
    model: str,
    effort: str,
    base_url: str = DEFAULT_BASE_URL,
    refresh_interval_seconds: int = DEFAULT_REFRESH_INTERVAL_SECONDS,
    codex_home: str | Path | None = None,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
    disable_auth: bool = False,
    deadline: float | None = None,
) -> dict[str, Any]:
    _refuse_on_windows("setup")
    paths = _paths(codex_home)
    _check_deadline(deadline)
    _ensure_layout(paths)
    interval = _validate_interval(refresh_interval_seconds)
    with _locked(paths, deadline=deadline):
        _check_deadline(deadline)
        previous_state = _read_state(paths, required=False, migrate=False, deadline=deadline)
        if previous_state is not None and previous_state.get("schema_version") in {
            LEGACY_SCHEMA_VERSION,
            GLOBAL_SCHEMA_VERSION,
        }:
            # Adopt the old root-owned install before fetching anything.  An
            # active adopted install must keep its root/profile values equal;
            # changing them here would create a hybrid configuration.
            if (
                model != previous_state.get("selected_model")
                or effort != previous_state.get("selected_effort")
                or base_url != previous_state.get("base_url")
                or refresh_interval_seconds != previous_state.get("refresh_interval_seconds")
            ):
                raise _error(
                    "config_conflict",
                    "the migrated ModelWarden installation is active; deactivate it before changing setup values",
                )
            previous_state = _migrate_global_locked(paths, previous_state, deadline=deadline)
        if disable_auth and any(
            os.environ.get(name)
            for name in ("MODELWARDEN_CLIENT_API_KEY", "MODELWARDEN_CLIENT_API_KEY_FILE")
        ):
            raise _error("credential_error", "--disable-auth conflicts with a configured client credential")
        # R11-28: resolve managed-file credentials BEFORE checking active auth transitions.
        credential = (
            None
            if disable_auth
            else _credential_from_environment(paths, reuse_managed=previous_state is not None)
        )
        auth_state_changes = previous_state is not None and (
            (credential is not None) != (previous_state.get("auth_enabled") is True)
        )
        if previous_state is not None and previous_state.get("schema_version") == SCHEMA_VERSION and previous_state.get("active") is True and (
            model != previous_state.get("selected_model")
            or effort != previous_state.get("selected_effort")
            or base_url != previous_state.get("base_url")
            or refresh_interval_seconds != previous_state.get("refresh_interval_seconds")
            or auth_state_changes
        ):
            raise _error(
                "config_conflict",
                "the ModelWarden profile is active in the root config; deactivate it before changing setup values",
            )
        catalog, rendered_catalog = _fetch_catalog(
            base_url,
            credential,
            _deadline_timeout(timeout, deadline),
        )
        _check_deadline(deadline)
        selected = _selectable(catalog, model, effort)
        raw_config, text, parsed = _read_config(paths)
        if previous_state is not None and previous_state.get("schema_version") == SCHEMA_VERSION:
            _profile_state_valid(paths, previous_state)
        rendered_config, originals, managed, block = _config_for_setup(
            paths,
            text,
            parsed,
            previous_state,
            base_url=base_url,
            model=model,
            effort=effort,
            auth_enabled=credential is not None,
            interval=interval,
        )
        snapshots = {
            paths.catalog: _snapshot_file(paths.catalog, CATALOG.MAX_RESPONSE_BYTES),
            paths.auth_helper: _snapshot_file(paths.auth_helper, len(AUTH_HELPER) + 4096),
            paths.credential: _snapshot_file(paths.credential, MAX_CREDENTIAL_BYTES),
            paths.config: _snapshot_file(paths.config, MAX_CONFIG_BYTES),
            paths.state: _snapshot_file(paths.state, MAX_STATE_BYTES),
        }
        # R11-30: preflight rendered outputs and provisional state size before the first write.
        if len(rendered_catalog) > CATALOG.MAX_RESPONSE_BYTES:
            raise _error("catalog_error", "rendered Codex catalog exceeds its size bound")
        if len(rendered_config) > MAX_CONFIG_BYTES:
            raise _error("config_error", "rendered Codex profile exceeds its size bound")
        credential_bytes = (credential + "\n").encode("utf-8") if credential is not None else b""
        if credential is not None and len(credential_bytes) > MAX_CREDENTIAL_BYTES:
            raise _error("credential_error", "client credential exceeds its size bound")
        provisional_state = _base_state(
            paths,
            base_url=base_url,
            interval=interval,
            model=model,
            effort=effort,
            originals=originals,
            managed=managed,
            block=block,
            auth_enabled=credential is not None,
            rendered_catalog=rendered_catalog,
            rendered_config=rendered_config,
            owned_backups=(
                list(previous_state.get("owned_backups", []))
                if previous_state is not None and isinstance(previous_state.get("owned_backups"), list)
                else []
            ),
        )
        if previous_state is not None and previous_state.get("active") is True:
            provisional_state["active"] = True
            provisional_state["activation"] = previous_state.get("activation")
            provisional_state["active_profile_sha256"] = hashlib.sha256(rendered_config).hexdigest()
        _encode_state(provisional_state, extra_margin=1024)
        desired: dict[Path, FileSnapshot] = {
            paths.catalog: FileSnapshot(
                existed=True,
                content=rendered_catalog,
                mode=snapshots[paths.catalog].mode if snapshots[paths.catalog].existed else 0o600,
            ),
            paths.auth_helper: FileSnapshot(existed=True, content=AUTH_HELPER, mode=0o700),
            paths.credential: (
                FileSnapshot(existed=True, content=credential_bytes, mode=0o600)
                if credential is not None
                else FileSnapshot(existed=False, content=b"", mode=0o600)
            ),
            paths.config: FileSnapshot(
                existed=True,
                content=rendered_config,
                mode=snapshots[paths.config].mode if snapshots[paths.config].existed else 0o600,
            ),
        }
        created_backups: dict[Path, FileSnapshot] = {}
        _require_config_unchanged(paths, raw_config)
        published: dict[Path, FileSnapshot] = {}
        try:
            _check_deadline(deadline)
            catalog_result = _write_catalog(paths, rendered_catalog, expected=snapshots[paths.catalog])
            _track_created_backup(created_backups, catalog_result, CATALOG.MAX_RESPONSE_BYTES)
            _capture_published(published, paths.catalog, CATALOG.MAX_RESPONSE_BYTES)
            _atomic_private_write(paths.auth_helper, AUTH_HELPER, 0o700, expected=snapshots[paths.auth_helper])
            _capture_published(published, paths.auth_helper, len(AUTH_HELPER) + 4096)
            if credential is not None:
                _atomic_private_write(
                    paths.credential,
                    credential_bytes,
                    0o600,
                    expected=snapshots[paths.credential],
                )
            else:
                _remove_regular_file(paths.credential, expected=snapshots[paths.credential])
            _capture_published(published, paths.credential, MAX_CREDENTIAL_BYTES)
            config_result = _write_config(paths, rendered_config, expected=snapshots[paths.config])
            _track_created_backup(created_backups, config_result, MAX_CONFIG_BYTES)
            _capture_published(published, paths.config, MAX_CONFIG_BYTES)
            state = dict(provisional_state)
            _record_owned_backup(state, catalog_result)
            _record_owned_backup(state, config_result)
            desired[paths.state] = FileSnapshot(existed=True, content=_encode_state(state), mode=0o600)
            _write_state(paths, state, expected=snapshots[paths.state])
            _capture_published(published, paths.state, MAX_STATE_BYTES)
            _check_deadline(deadline)
        except ControllerError as original_error:
            try:
                _restore_snapshots(
                    snapshots,
                    created_backups=created_backups,
                    published=published,
                    desired=desired,
                )
            except ControllerError as rollback_error:
                raise rollback_error from original_error
            raise
    return {
        "ok": True,
        "action": "setup",
        "model": selected["slug"],
        "effort": effort,
        "models": len(catalog["models"]),
        "refresh_interval_seconds": interval,
        "config": config_result.split(":", 1)[0],
        "restart_required": True,
        "new_thread_required": True,
        "message": "Start a new Codex process or thread to consume the ModelWarden profile",
    }


def _load_catalog_file(paths: Paths, state: Mapping[str, Any]) -> dict[str, Any]:
    raw = _read_bounded(paths.catalog, CATALOG.MAX_RESPONSE_BYTES)
    assert raw is not None
    expected_hash = state.get("catalog_sha256")
    if not isinstance(expected_hash, str) or hashlib.sha256(raw).hexdigest() != expected_hash:
        raise _error("catalog_error", "managed Codex catalog failed its integrity check")
    try:
        value = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise _error("catalog_error", "managed Codex catalog is invalid") from exc
    if not isinstance(value, dict):
        raise _error("catalog_error", "managed Codex catalog is invalid")
    return value


def _refresh_locked(
    paths: Paths,
    state: dict[str, Any],
    *,
    force: bool,
    timeout: float,
    deadline: float | None = None,
) -> dict[str, Any]:
    _check_deadline(deadline)
    if state.get("schema_version") == SCHEMA_VERSION:
        _profile_state_valid(paths, state)
    interval = _validate_interval(state.get("refresh_interval_seconds"))
    now = int(time.time())
    last = state.get("last_refresh_success_unix")
    if (
        not force
        and isinstance(last, int)
        and now - last < interval
        and _regular_file(paths.catalog, missing_ok=True) is not None
    ):
        _check_deadline(deadline)
        _load_catalog_file(paths, state)
        return {
            "ok": True,
            "action": "refresh",
            "refreshed": False,
            "reason": "not_due",
            "next_refresh_in_seconds": max(0, interval - (now - last)),
        }
    snapshots = {
        paths.catalog: _snapshot_file(paths.catalog, CATALOG.MAX_RESPONSE_BYTES),
        paths.credential: _snapshot_file(paths.credential, MAX_CREDENTIAL_BYTES),
        paths.state: _snapshot_file(paths.state, MAX_STATE_BYTES),
    }
    backup_snapshots = _backup_snapshot(paths.catalog)
    state["last_refresh_attempt_unix"] = now
    try:
        credential = (
            _credential_from_environment(paths, reuse_managed=True)
            if state.get("auth_enabled") is True
            else None
        )
        if state.get("auth_enabled") is True and credential is None:
            raise _error("credential_error", "managed client credential is unavailable")
        catalog, rendered = _fetch_catalog(
            str(state.get("base_url", "")),
            credential,
            _deadline_timeout(timeout, deadline),
        )
        _check_deadline(deadline)
    except ControllerError as exc:
        # A failed fetch has not touched catalog/credential. Preserve the
        # historical diagnostic state update, but leave all managed bytes
        # unchanged if recording that diagnostic itself fails.
        state["last_refresh_error"] = {"code": exc.code, "message": exc.message}
        published_fetch: dict[Path, FileSnapshot] = {}
        try:
            _check_deadline(deadline)
            _write_state(paths, state, expected=snapshots[paths.state])
            _capture_published(published_fetch, paths.state, MAX_STATE_BYTES)
            _check_deadline(deadline)
        except ControllerError as write_error:
            try:
                _restore_snapshots(
                    snapshots,
                    preserve_backups=backup_snapshots,
                    published=published_fetch,
                )
            except ControllerError as rollback_error:
                raise rollback_error from write_error
            raise write_error from exc
        raise

    published: dict[Path, FileSnapshot] = {}
    created_backups: dict[Path, FileSnapshot] = {}
    if len(rendered) > CATALOG.MAX_RESPONSE_BYTES:
        raise _error("catalog_error", "rendered Codex catalog exceeds its size bound")
    credential_bytes = (credential + "\n").encode("utf-8") if credential is not None else b""
    if credential is not None and len(credential_bytes) > MAX_CREDENTIAL_BYTES:
        raise _error("credential_error", "client credential exceeds its size bound")
    provisional_state = dict(state)
    provisional_state["catalog_sha256"] = hashlib.sha256(rendered).hexdigest()
    provisional_state["last_refresh_success_unix"] = int(time.time())
    provisional_state["last_refresh_error"] = None
    _encode_state(provisional_state, extra_margin=512)
    desired: dict[Path, FileSnapshot] = {
        paths.catalog: FileSnapshot(
            existed=True,
            content=rendered,
            mode=snapshots[paths.catalog].mode if snapshots[paths.catalog].existed else 0o600,
        ),
    }
    if credential is not None:
        desired[paths.credential] = FileSnapshot(existed=True, content=credential_bytes, mode=0o600)
    try:
        _check_deadline(deadline)
        result = _write_catalog(paths, rendered, expected=snapshots[paths.catalog])
        _track_created_backup(created_backups, result, CATALOG.MAX_RESPONSE_BYTES)
        _capture_published(published, paths.catalog, CATALOG.MAX_RESPONSE_BYTES)
        if credential is not None:
            _atomic_private_write(
                paths.credential,
                credential_bytes,
                0o600,
                expected=snapshots[paths.credential],
            )
            _capture_published(published, paths.credential, MAX_CREDENTIAL_BYTES)
        _record_owned_backup(provisional_state, result)
        state = provisional_state
        desired[paths.state] = FileSnapshot(existed=True, content=_encode_state(state), mode=0o600)
        _write_state(paths, state, expected=snapshots[paths.state])
        _capture_published(published, paths.state, MAX_STATE_BYTES)
        _check_deadline(deadline)
        return {
            "ok": True,
            "action": "refresh",
            "refreshed": True,
            "catalog": result.split(":", 1)[0],
            "models": len(catalog["models"]),
            "selection_preserved": True,
            "restart_required_for_catalog_changes": True,
            "new_thread_required": True,
            "message": "Start a new Codex process or thread to consume the refreshed profile catalog",
        }
    except ControllerError as exc:
        try:
            _restore_snapshots(
                snapshots,
                created_backups=created_backups,
                published=published,
                desired=desired,
            )
        except ControllerError as rollback_error:
            raise rollback_error from exc
        raise


def refresh(
    *,
    force: bool = False,
    codex_home: str | Path | None = None,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
    deadline: float | None = None,
) -> dict[str, Any]:
    _refuse_on_windows("refresh")
    paths = _paths(codex_home)
    _check_deadline(deadline)
    with _locked(paths, deadline=deadline):
        state = _read_state(paths, migrate=False, deadline=deadline)
        assert state is not None
        if state.get("schema_version") in {LEGACY_SCHEMA_VERSION, GLOBAL_SCHEMA_VERSION}:
            state = _migrate_global_locked(paths, state, deadline=deadline)
        return _refresh_locked(paths, state, force=force, timeout=timeout, deadline=deadline)


def select(
    *,
    model: str,
    effort: str,
    codex_home: str | Path | None = None,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
    deadline: float | None = None,
) -> dict[str, Any]:
    _refuse_on_windows("select")
    paths = _paths(codex_home)
    _check_deadline(deadline)
    with _locked(paths, deadline=deadline):
        state = _read_state(paths, migrate=False, deadline=deadline)
        assert state is not None
        if state.get("schema_version") in {LEGACY_SCHEMA_VERSION, GLOBAL_SCHEMA_VERSION}:
            state = _migrate_global_locked(paths, state, deadline=deadline)
            if state.get("active") is True and (
                model != state.get("selected_model") or effort != state.get("selected_effort")
            ):
                raise _error(
                    "config_conflict",
                    "the migrated ModelWarden installation is active; deactivate it before changing selection",
                )
        elif state.get("active") is True and (
            model != state.get("selected_model") or effort != state.get("selected_effort")
        ):
            raise _error(
                "config_conflict",
                "the ModelWarden profile is active in the root config; deactivate it before changing selection",
            )
        _refresh_locked(paths, state, force=False, timeout=timeout, deadline=deadline)
        _check_deadline(deadline)
        state = _read_state(paths, deadline=deadline)
        assert state is not None
        catalog = _load_catalog_file(paths, state)
        selected = _selectable(catalog, model, effort)
        # R11-33: revalidate the full profile hash after refresh.
        raw_config, without_block, _parsed, block = _profile_state_valid(paths, state)
        managed_value = state.get("managed")
        if not isinstance(managed_value, dict):
            raise _error("state_error", "ModelWarden Codex managed settings are invalid")
        managed = dict(managed_value)
        managed.update({"model": model, "model_reasoning_effort": effort})
        updated = _set_root_values(without_block, managed)
        if updated and not updated.endswith("\n"):
            updated += "\n"
        if updated and not updated.endswith("\n\n"):
            updated += "\n"
        updated += block.lstrip("\n")
        _parse_config(updated)
        updated_bytes = updated.encode("utf-8")
        if len(updated_bytes) > MAX_CONFIG_BYTES:
            raise _error("config_error", "rendered Codex profile exceeds its size bound")
        snapshots = {
            paths.config: _snapshot_file(paths.config, MAX_CONFIG_BYTES),
            paths.state: _snapshot_file(paths.state, MAX_STATE_BYTES),
        }
        provisional_state = dict(state)
        provisional_state["selected_model"] = model
        provisional_state["selected_effort"] = effort
        provisional_state["managed"] = managed
        provisional_state["profile_sha256"] = hashlib.sha256(updated_bytes).hexdigest()
        _encode_state(provisional_state, extra_margin=512)
        desired: dict[Path, FileSnapshot] = {
            paths.config: FileSnapshot(
                existed=True,
                content=updated_bytes,
                mode=snapshots[paths.config].mode if snapshots[paths.config].existed else 0o600,
            ),
        }
        created_backups: dict[Path, FileSnapshot] = {}
        _require_config_unchanged(paths, raw_config)
        published: dict[Path, FileSnapshot] = {}
        try:
            _check_deadline(deadline)
            config_result = _write_config(paths, updated_bytes, expected=snapshots[paths.config])
            _track_created_backup(created_backups, config_result, MAX_CONFIG_BYTES)
            _capture_published(published, paths.config, MAX_CONFIG_BYTES)
            _check_deadline(deadline)
            state = provisional_state
            _record_owned_backup(state, config_result)
            desired[paths.state] = FileSnapshot(existed=True, content=_encode_state(state), mode=0o600)
            _write_state(paths, state, expected=snapshots[paths.state])
            _capture_published(published, paths.state, MAX_STATE_BYTES)
            _check_deadline(deadline)
        except ControllerError as original_error:
            try:
                _restore_snapshots(
                    snapshots,
                    created_backups=created_backups,
                    published=published,
                    desired=desired,
                )
            except ControllerError as rollback_error:
                raise rollback_error from original_error
            raise
    return {
        "ok": True,
        "action": "select",
        "model": selected["slug"],
        "effort": effort,
        "config": config_result.split(":", 1)[0],
        "restart_required": True,
        "new_thread_required": True,
        "message": "Start a new Codex process or thread to consume the selected profile values",
    }


def _assert_root_has_no_managed_provider(paths: Paths) -> None:
    """R11-34: ensure inactive state is consistent with root config."""
    if _regular_file(paths.root_config, missing_ok=True) is None:
        return
    _raw_root, root_text, parsed_root = _read_config(paths, paths.root_config)
    if (
        _active_marker_block(root_text) is not None
        or parsed_root.get("model_provider") == PROVIDER_ID
        or (
            isinstance(parsed_root.get("model_providers"), dict)
            and PROVIDER_ID in parsed_root.get("model_providers", {})
        )
    ):
        raise _error(
            "config_conflict",
            "Codex root config still contains a ModelWarden provider while state is inactive",
        )


def _plugin_discovery(paths: Paths) -> dict[str, Any]:
    """Report only explicit registration in this Codex home. Hook trust and
    the optional routing profile have their own independent status."""
    try:
        _, _, config = _read_config(paths, paths.root_config)
    except (OSError, ControllerError):
        return {"plugin_registration": "unavailable"}
    plugins = config.get("plugins")
    if not isinstance(plugins, dict):
        return {}
    entry = plugins.get(HOOKS_PLUGIN_ID)
    if not isinstance(entry, dict) or type(entry.get("enabled")) is not bool:
        return {}
    enabled = entry["enabled"]
    return {
        "plugin_registration": "enabled" if enabled else "disabled",
        "plugin_help": (
            "Open /skills or type $modelwarden in this Codex home. "
            "The installed field describes the optional routing profile. Hook checks are separate."
            if enabled else
            "ModelWarden is disabled in this Codex home. Open /plugins here, "
            "enable ModelWarden for Codex if wanted, then start a fresh CLI process. "
            "This does not change model routing or grant hook trust."
        ),
    }


def status(*, codex_home: str | Path | None = None, deadline: float | None = None) -> dict[str, Any]:
    _refuse_on_windows("status")
    paths = _paths(codex_home)
    _check_deadline(deadline)
    discovery = _plugin_discovery(paths)
    if _regular_file(paths.state, missing_ok=True) is None:
        return {"ok": True, "action": "status", "installed": False, **discovery}
    with _locked(paths, deadline=deadline):
        _check_deadline(deadline)
        # Status is observational.  In particular, a schema-1 legacy state
        # must not be rewritten merely because an operator asks for status;
        # setup/refresh retain the explicit migration path.
        state = _read_state(paths, required=False, migrate=False, deadline=deadline)
        if state is None:
            return {"ok": True, "action": "status", "installed": False, **discovery}
        legacy_global = state.get("schema_version") in {LEGACY_SCHEMA_VERSION, GLOBAL_SCHEMA_VERSION}
        if legacy_global:
            _legacy_global_state_valid(paths, state)
        else:
            _profile_raw, _profile_without, profile_parsed, _profile_block = _profile_state_valid(paths, state)
            if state.get("active") is True:
                raw_root, root_text, parsed_root = _read_config(paths, paths.root_config)
                activation = state.get("activation")
                if not isinstance(activation, dict):
                    raise _error("state_error", "active ModelWarden Codex state is missing activation data")
                _assert_active_root(
                    paths,
                    raw_root,
                    parsed_root,
                    _active_marker_block(root_text),
                    activation,
                    _managed_provider_table(profile_parsed),
                )
            else:
                _assert_root_has_no_managed_provider(paths)
        catalog = _load_catalog_file(paths, state)
        _check_deadline(deadline)
        models: list[dict[str, Any]] = []
        for item in catalog.get("models", []):
            if not isinstance(item, dict):
                continue
            slug = item.get("slug")
            levels = item.get("supported_reasoning_levels", [])
            if not isinstance(slug, str) or slug.startswith("_") or WILDCARD_RE.search(slug):
                continue
            models.append(
                {
                    "model": slug,
                    "efforts": [
                        level["effort"]
                        for level in levels
                        if isinstance(level, dict) and isinstance(level.get("effort"), str)
                    ],
                }
            )
        selected_model = state.get("selected_model")
        selected_effort = state.get("selected_effort")
        selected_available = any(
            item["model"] == selected_model and selected_effort in item["efforts"] for item in models
        )
        last = state.get("last_refresh_success_unix")
        interval = state.get("refresh_interval_seconds")
        due = not isinstance(last, int) or not isinstance(interval, int) or int(time.time()) - last >= interval
        native_root_available = _regular_file(paths.root_config, missing_ok=True) is not None
        native_cache_available = _regular_file(paths.native_cache, missing_ok=True) is not None
        native_available = native_root_available and native_cache_available
        _check_deadline(deadline)
        return {
            "ok": True,
            "action": "status",
            "installed": True,
            **discovery,
            "provider": PROVIDER_ID,
            "profile": str(paths.config),
            "active": True if legacy_global else bool(state.get("active", False)),
            "native_account_quota": (
                "requires_native_profile"
                if legacy_global or state.get("active") is True
                else "available" if native_available else "unavailable"
            ),
            "native_status_note": (
                "Deactivate ModelWarden and start a new Codex thread/process to view native status and account quota"
                if legacy_global or state.get("active") is True
                else (
                    "Native root config and models cache are available"
                    if native_available
                    else "Native root config and models cache are not both available"
                )
            ),
            "native_root_available": native_root_available,
            "native_cache_available": native_cache_available,
            "selected_model": selected_model,
            "selected_effort": selected_effort,
            "selected_available": selected_available,
            "models": models,
            "refresh_interval_seconds": interval,
            "refresh_due": due,
            "last_refresh_success_unix": last,
            "last_refresh_error": state.get("last_refresh_error"),
            "restart_required_after_selection_or_catalog_change": True,
        }


def activate(*, codex_home: str | Path | None = None, deadline: float | None = None) -> dict[str, Any]:
    """Atomically make the managed profile the desktop/root configuration."""
    _refuse_on_windows("activate")

    paths = _paths(codex_home)
    _check_deadline(deadline)
    with _locked(paths, deadline=deadline):
        state = _read_state(paths, migrate=False, deadline=deadline)
        if state is None:
            raise _error("not_installed", "ModelWarden Codex profile is not installed")
        if state.get("schema_version") in {LEGACY_SCHEMA_VERSION, GLOBAL_SCHEMA_VERSION}:
            state = _migrate_global_locked(paths, state, deadline=deadline)
        profile_raw, _profile_without, profile_parsed, profile_block = _profile_state_valid(paths, state)
        if state.get("active") is True:
            activation = state.get("activation")
            if not isinstance(activation, dict):
                raise _error("state_error", "active ModelWarden Codex state is missing activation data")
            raw_root, _root_text, parsed_root = _read_config(paths, paths.root_config)
            _assert_active_root(
                paths,
                raw_root,
                parsed_root,
                _active_marker_block(_root_text),
                activation,
                _managed_provider_table(profile_parsed),
            )
            return {
                "ok": True,
                "action": "activate",
                "active": True,
                "already_active": True,
                "profile": str(paths.config),
                "restart_required": True,
                "new_thread_required": True,
                "message": "Start a new Codex process or thread to use the active ModelWarden root configuration",
            }
        raw_root, root_text, parsed_root = _read_config(paths, paths.root_config)
        _without_block, existing_block = _managed_block(root_text)
        if existing_block is not None or parsed_root.get("model_provider") == PROVIDER_ID or (
            isinstance(parsed_root.get("model_providers"), dict)
            and PROVIDER_ID in parsed_root.get("model_providers", {})
        ):
            raise _error("config_conflict", "Codex root config already contains a ModelWarden provider outside this profile")
        managed = state.get("managed")
        if not isinstance(managed, dict) or set(managed) != set(MANAGED_KEYS):
            raise _error("state_error", "ModelWarden Codex profile selection state is invalid")
        updated = _set_root_values(root_text, managed)
        updated = _append_provider_block(updated, profile_block)
        _parse_config(updated)
        snapshots = {
            paths.root_config: _snapshot_file(paths.root_config, MAX_CONFIG_BYTES),
            paths.state: _snapshot_file(paths.state, MAX_STATE_BYTES),
        }
        updated_bytes = updated.encode("utf-8")
        if len(updated_bytes) > MAX_CONFIG_BYTES:
            raise _error("config_error", "rendered Codex root config exceeds its size bound")
        active_mode = snapshots[paths.root_config].mode if snapshots[paths.root_config].existed else 0o600
        provisional_state = dict(state)
        provisional_state["active"] = True
        provisional_state["activation"] = _snapshot_activation(
            snapshots[paths.root_config],
            active_content=updated_bytes,
            active_mode=active_mode,
            managed=managed,
            provider_block=profile_block,
            original_values=_original_values(parsed_root),
            original_provider_block=existing_block,
        )
        provisional_state["active_profile_sha256"] = hashlib.sha256(profile_raw).hexdigest()
        _encode_state(provisional_state, extra_margin=512)
        desired: dict[Path, FileSnapshot] = {
            paths.root_config: FileSnapshot(existed=True, content=updated_bytes, mode=active_mode),
        }
        created_backups: dict[Path, FileSnapshot] = {}
        _require_path_unchanged(paths.config, profile_raw)
        _require_path_unchanged(paths.root_config, raw_root)
        published: dict[Path, FileSnapshot] = {}
        try:
            _check_deadline(deadline)
            root_result = _write_config_path(
                paths.root_config,
                updated_bytes,
                expected=snapshots[paths.root_config],
            )
            _track_created_backup(created_backups, root_result, MAX_CONFIG_BYTES)
            _capture_published(published, paths.root_config, MAX_CONFIG_BYTES)
            state = provisional_state
            _record_owned_backup(state, root_result)
            desired[paths.state] = FileSnapshot(existed=True, content=_encode_state(state), mode=0o600)
            _write_state(paths, state, expected=snapshots[paths.state])
            _capture_published(published, paths.state, MAX_STATE_BYTES)
            _check_deadline(deadline)
        except ControllerError as original_error:
            try:
                _restore_snapshots(
                    snapshots,
                    created_backups=created_backups,
                    published=published,
                    desired=desired,
                )
            except ControllerError as rollback_error:
                raise rollback_error from original_error
            raise
    return {
        "ok": True,
        "action": "activate",
        "active": True,
        "profile": str(paths.config),
        "root_config": str(paths.root_config),
        "restart_required": True,
        "new_thread_required": True,
        "message": "Start a new Codex process or thread to use the active ModelWarden root configuration",
    }


def _assert_active_root(
    paths: Paths,
    raw_root: bytes,
    parsed_root: Mapping[str, Any],
    block: str | None,
    activation: Mapping[str, Any],
    expected_provider: Mapping[str, Any],
) -> bool:
    """Validate plugin-owned root semantics and report byte-identical state.

    Codex is allowed to rewrite TOML formatting and comments.  The root hash
    and exact marker block are therefore diagnostic fast-path signals, not
    ownership checks.  The managed root values and the complete parsed
    provider table remain exact ownership boundaries.
    """

    managed = activation.get("managed")
    expected_block_hash = activation.get("provider_block_sha256")
    if not isinstance(managed, dict) or set(managed) != set(MANAGED_KEYS) or not isinstance(expected_block_hash, str):
        raise _error("state_error", "ModelWarden Codex activation state is invalid")
    if any(
        key not in parsed_root or not _toml_values_equal(parsed_root[key], managed[key])
        for key in OWNED_ROOT_KEYS
    ):
        raise _error("config_conflict", "Codex root ModelWarden settings were edited outside the plugin")
    # A model or effort chosen in the client stays valid as long as it is a plain non-empty string.
    if any(
        not isinstance(parsed_root.get(key), str) or not parsed_root[key].strip()
        for key in USER_SELECTABLE_ROOT_KEYS
    ):
        raise _error("config_conflict", "Codex root ModelWarden settings were edited outside the plugin")
    if not _toml_values_equal(_managed_provider_table(parsed_root), dict(expected_provider)):
        raise _error("config_conflict", "Codex root ModelWarden provider block was edited outside the plugin")
    expected_root_hash = activation.get("active_root_sha256")
    if not isinstance(expected_root_hash, str):
        raise _error("state_error", "Codex root activation hash is invalid")
    expected_mode = activation.get("active_root_mode")
    if not isinstance(expected_mode, int) or isinstance(expected_mode, bool) or not 0 <= expected_mode <= 0o777:
        raise _error("state_error", "Codex root activation mode is invalid")
    current_mode = stat.S_IMODE(_regular_file(paths.root_config).st_mode)  # type: ignore[union-attr]
    if current_mode != expected_mode:
        raise _error("config_conflict", "Codex root mode was edited outside the plugin")
    return (
        hashlib.sha256(raw_root).hexdigest() == expected_root_hash
        and block is not None
        and hashlib.sha256(block.encode("utf-8")).hexdigest() == expected_block_hash
    )


def _deactivation_root_content(
    root_text: str,
    original_snapshot: FileSnapshot,
    activation: Mapping[str, Any],
    *,
    unchanged: bool,
) -> tuple[bytes | None, int]:
    """Build a guarded native restore while retaining unrelated root edits."""

    if unchanged:
        return (
            original_snapshot.content if original_snapshot.existed else None,
            original_snapshot.mode,
        )
    original = _validate_original_values(activation.get("original"))
    stripped = _strip_active_provider(root_text)
    changes: dict[str, str | object] = {
        key: original[key]["value"] if original[key]["present"] else DELETE
        for key in MANAGED_KEYS
    }
    restored_text = _set_root_values(stripped, changes)
    restored_parsed = _parse_config(restored_text)
    if original_snapshot.existed:
        try:
            original_text = original_snapshot.content.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise _error("state_error", "ModelWarden Codex original root snapshot is invalid") from exc
        original_parsed = _parse_config(original_text)
        if _toml_values_equal(restored_parsed, original_parsed):
            return original_snapshot.content, original_snapshot.mode
    elif not restored_parsed:
        return None, original_snapshot.mode
    return restored_text.encode("utf-8"), original_snapshot.mode


def _deactivate_locked(
    paths: Paths,
    state: dict[str, Any],
    *,
    deadline: float | None = None,
) -> dict[str, Any]:
    """Deactivate while the caller owns the state lock."""

    profile_raw, _profile_without, profile_parsed, _profile_block = _profile_state_valid(paths, state)
    if state.get("active") is not True:
        if state.get("schema_version") == SCHEMA_VERSION:
            _assert_root_has_no_managed_provider(paths)
        return {
            "ok": True,
            "action": "deactivate",
            "active": False,
            "already_inactive": True,
            "restart_required": True,
            "new_thread_required": True,
        }
    activation = state.get("activation")
    if not isinstance(activation, dict):
        raise _error("state_error", "active ModelWarden Codex state is missing activation data")
    raw_root, root_text, parsed_root = _read_config(paths, paths.root_config)
    block = _active_marker_block(root_text)
    root_unchanged = _assert_active_root(
        paths,
        raw_root,
        parsed_root,
        block,
        activation,
        _managed_provider_table(profile_parsed),
    )
    _validate_original_values(activation.get("original"))
    original_snapshot = _decode_root_snapshot(activation)
    restored_content, restored_mode = _deactivation_root_content(
        root_text,
        original_snapshot,
        activation,
        unchanged=root_unchanged,
    )
    snapshots = {
        paths.root_config: _snapshot_file(paths.root_config, MAX_CONFIG_BYTES),
        paths.state: _snapshot_file(paths.state, MAX_STATE_BYTES),
    }
    if restored_content is not None and len(restored_content) > MAX_CONFIG_BYTES:
        raise _error("config_error", "restored Codex root config exceeds its size bound")
    provisional_state = dict(state)
    provisional_state["active"] = False
    provisional_state["activation"] = None
    provisional_state.pop("active_profile_sha256", None)
    _encode_state(provisional_state, extra_margin=512)
    desired: dict[Path, FileSnapshot] = {
        paths.root_config: FileSnapshot(
            existed=restored_content is not None,
            content=restored_content or b"",
            mode=restored_mode,
        ),
    }
    created_backups: dict[Path, FileSnapshot] = {}
    _require_path_unchanged(paths.config, profile_raw)
    _require_path_unchanged(paths.root_config, raw_root)
    published: dict[Path, FileSnapshot] = {}
    try:
        _check_deadline(deadline)
        if restored_content is not None:
            root_result = _write_config_path(
                paths.root_config,
                restored_content,
                expected=snapshots[paths.root_config],
                mode=restored_mode,
            )
            _track_created_backup(created_backups, root_result, MAX_CONFIG_BYTES)
            _capture_published(published, paths.root_config, MAX_CONFIG_BYTES)
        else:
            _remove_regular_file(paths.root_config, expected=snapshots[paths.root_config])
            _capture_published(published, paths.root_config, MAX_CONFIG_BYTES)
            root_result = "removed: root"
        state = provisional_state
        if restored_content is not None:
            _record_owned_backup(state, root_result)
        desired[paths.state] = FileSnapshot(existed=True, content=_encode_state(state), mode=0o600)
        _write_state(paths, state, expected=snapshots[paths.state])
        _capture_published(published, paths.state, MAX_STATE_BYTES)
        _check_deadline(deadline)
    except ControllerError as original_error:
        try:
            _restore_snapshots(
                snapshots,
                created_backups=created_backups,
                published=published,
                desired=desired,
            )
        except ControllerError as rollback_error:
            raise rollback_error from original_error
        raise
    return {
        "ok": True,
        "action": "deactivate",
        "active": False,
        "native_restored": True,
        "restart_required": True,
        "new_thread_required": True,
        "message": "Start a new Codex process or thread after deactivation to use native status and account quota",
    }


def deactivate(*, codex_home: str | Path | None = None, deadline: float | None = None) -> dict[str, Any]:
    """Restore native-owned values while preserving unrelated active edits."""
    _refuse_on_windows("deactivate")

    paths = _paths(codex_home)
    _check_deadline(deadline)
    with _locked(paths, deadline=deadline):
        state = _read_state(paths, migrate=False, deadline=deadline)
        if state is None:
            return {"ok": True, "action": "deactivate", "active": False, "installed": False}
        if state.get("schema_version") in {LEGACY_SCHEMA_VERSION, GLOBAL_SCHEMA_VERSION}:
            state = _migrate_global_locked(paths, state, deadline=deadline)
        return _deactivate_locked(paths, state, deadline=deadline)


def _with_hooks_removed(result: dict[str, Any], hooks_removed: bool) -> dict[str, Any]:
    if hooks_removed:
        result["hooks_mode_removed"] = True
    return result


def uninstall(*, codex_home: str | Path | None = None, deadline: float | None = None) -> dict[str, Any]:
    _refuse_on_windows("uninstall")
    paths = _paths(codex_home)
    _check_deadline(deadline)
    profile_removed = False
    if _regular_file(paths.state, missing_ok=True) is not None:
        with _locked(paths, deadline=deadline):
            _check_deadline(deadline)
            state = _read_state(paths, required=False, migrate=False, deadline=deadline)
            if state is not None:
                if state.get("schema_version") in {LEGACY_SCHEMA_VERSION, GLOBAL_SCHEMA_VERSION}:
                    state = _migrate_global_locked(paths, state, deadline=deadline)
                if state.get("active") is True:
                    _deactivate_locked(paths, state, deadline=deadline)
                    state = _read_state(paths, required=True, migrate=False, deadline=deadline)
                    assert state is not None
                if state.get("active") is True:
                    raise _error("config_conflict", "ModelWarden remained active during uninstall; retry the request")
                if state.get("schema_version") == SCHEMA_VERSION:
                    _assert_root_has_no_managed_provider(paths)
                raw_config, _text, _parsed, _block = _profile_state_valid(paths, state)
                owned_backups = _owned_backup_paths(paths, state)
                snapshots = {
                    paths.config: _snapshot_file(paths.config, 4 * 1024 * 1024),
                    paths.credential: _snapshot_file(paths.credential, MAX_CREDENTIAL_BYTES),
                    paths.auth_helper: _snapshot_file(paths.auth_helper, len(AUTH_HELPER) + 4096),
                    paths.catalog: _snapshot_file(paths.catalog, CATALOG.MAX_RESPONSE_BYTES),
                    paths.state: _snapshot_file(paths.state, MAX_STATE_BYTES),
                }
                backup_limits = {
                    paths.config: 4 * 1024 * 1024,
                    paths.root_config: 4 * 1024 * 1024,
                    paths.catalog: CATALOG.MAX_RESPONSE_BYTES,
                }
                for backup in owned_backups:
                    target = next(
                        (path for path in backup_limits if backup.name.startswith(f"{path.name}.bak-") and backup.parent == path.parent),
                        None,
                    )
                    if target is None:
                        raise _error("state_error", "ModelWarden Codex backup ownership state is invalid")
                    snapshots[backup] = _snapshot_file(backup, backup_limits[target])
                backup_snapshots = _backup_snapshot(paths.config, paths.root_config, paths.catalog)
                _require_config_unchanged(paths, raw_config)
                published: dict[Path, FileSnapshot] = {}
                remove_targets = [paths.config, paths.credential, paths.auth_helper, paths.catalog, paths.state, *owned_backups]
                desired = {
                    path: FileSnapshot(existed=False, content=b"", mode=0o600)
                    for path in remove_targets
                }
                try:
                    _check_deadline(deadline)
                    for path in remove_targets:
                        _check_deadline(deadline)
                        _remove_regular_file(path, expected=snapshots[path])
                        _capture_published(
                            published,
                            path,
                            backup_limits.get(path, MAX_STATE_BYTES if path == paths.state else MAX_CREDENTIAL_BYTES),
                        )
                    _check_deadline(deadline)
                except ControllerError as original_error:
                    try:
                        _restore_snapshots(
                            snapshots,
                            preserve_backups=backup_snapshots,
                            published=published,
                            desired=desired,
                        )
                    except ControllerError as rollback_error:
                        raise rollback_error from original_error
                    raise
                profile_removed = True
    # R8-48: validate/remove profile BEFORE disabling hooks so a profile error never leaves hooks disabled.
    hooks_removed = hooks_disable(codex_home=codex_home, deadline=deadline)["removed"]
    if not profile_removed:
        return _with_hooks_removed({"ok": True, "action": "uninstall", "installed": False}, hooks_removed)
    return _with_hooks_removed(
        {
            "ok": True,
            "action": "uninstall",
            "installed": False,
            "profile_removed": True,
            "native_config_untouched": True,
            "restart_required": True,
            "new_thread_required": True,
        },
        hooks_removed,
    )


def _refresh_backoff_seconds(interval: int, failures: int) -> int:
    """Return bounded outage backoff that never exceeds the refresh interval."""

    interval = _validate_interval(interval)
    if failures <= 0:
        return interval
    # The interval is also the outage ceiling.  Cap the exponent before the
    # multiplication so a long-lived unavailable endpoint cannot overflow or
    # create an unbounded sleep value.
    exponent = min(failures - 1, 30)
    return min(interval, max(MIN_REFRESH_INTERVAL_SECONDS, MIN_REFRESH_INTERVAL_SECONDS * (2**exponent)))


def _state_present(paths: Paths) -> bool:
    return _regular_file(paths.state, missing_ok=True) is not None


def _coordinator_sleep(paths: Paths, delay: int) -> bool:
    """Sleep without delaying uninstall takeover for the whole interval."""

    end = time.monotonic() + max(MIN_REFRESH_INTERVAL_SECONDS, delay)
    while _state_present(paths):
        remaining = end - time.monotonic()
        if remaining <= 0:
            return True
        time.sleep(min(1.0, remaining))
    return False


def _state_refresh_interval(paths: Paths) -> int:
    try:
        state = _read_state(paths, required=False)
    except ControllerError:
        return DEFAULT_REFRESH_INTERVAL_SECONDS
    if state is None:
        return DEFAULT_REFRESH_INTERVAL_SECONDS
    try:
        return _validate_interval(state.get("refresh_interval_seconds"))
    except ControllerError:
        return DEFAULT_REFRESH_INTERVAL_SECONDS


def _coordinator_loop(paths: Paths) -> None:
    failures = 0
    while True:
        if not _state_present(paths):
            return
        try:
            leader = _open_lock(paths.worker_lock, blocking=False)
        except ControllerError:
            return
        if leader is None:
            if not _coordinator_sleep(paths, MIN_REFRESH_INTERVAL_SECONDS):
                return
            continue
        try:
            while _state_present(paths):
                try:
                    result = refresh(codex_home=paths.codex_home)
                    failures = 0
                    interval = _state_refresh_interval(paths)
                    next_delay = result.get("next_refresh_in_seconds") if isinstance(result, dict) else None
                    delay = (
                        max(MIN_REFRESH_INTERVAL_SECONDS, min(interval, int(next_delay)))
                        if isinstance(next_delay, int)
                        else interval
                    )
                except Exception:
                    failures += 1
                    interval = _state_refresh_interval(paths)
                    delay = _refresh_backoff_seconds(interval, failures)
                if not _coordinator_sleep(paths, delay):
                    return
        finally:
            try:
                _unlock(leader)
            finally:
                os.close(leader)
        return


def start_background_refresh(*, codex_home: str | Path | None = None) -> threading.Thread | None:
    if _on_windows():
        return None
    paths = _paths(codex_home)
    if _regular_file(paths.state, missing_ok=True) is None:
        return None
    thread = threading.Thread(
        target=_coordinator_loop,
        args=(paths,),
        name="modelwarden-codex-refresh",
        daemon=True,
    )
    thread.start()
    return thread


# ---------------------------------------------------------------------------
# Hooks mode: Codex tool-call safety through the plugin's hooks, with or without
# proxying inference.  The plugin ships ``hooks/hooks.json``; Codex ignores a new
# hook until it is trusted, so enabling hooks mode writes a managed block of
# ``[hooks.state."<key>"]`` ``trusted_hash`` (and ``trusted_content_hash`` for modern
# compound hashes) entries into the root config.toml, using the keys and hashes Codex
# itself reports through ``codex app-server`` ``hooks/list`` (offline).  Everything else
# in config.toml is preserved; disable or uninstall removes exactly that block and the
# plugin's hooks state.
# ---------------------------------------------------------------------------

HOOKS_BEGIN_MARKER = "# BEGIN MODELWARDEN CODEX HOOKS (managed; use the plugin to edit)"
HOOKS_END_MARKER = "# END MODELWARDEN CODEX HOOKS"
HOOKS_STATE_NAME = "hooks.json"
HOOKS_KEY_NAME = "hooks-client-key"
HOOKS_SCHEMA_VERSION = 1
HOOKS_MODES = ("proxy", "hooks", "both")
HOOKS_PLUGIN_NAME = "modelwarden-codex"
# The downloaded marketplace (`.agents/plugins/marketplace.json`) this plugin ships in.
HOOKS_MARKETPLACE = "modelwarden-codex-local"
HOOKS_PLUGIN_ID = f"{HOOKS_PLUGIN_NAME}@{HOOKS_MARKETPLACE}"
HOOKS_RELATIVE_PATH = "hooks/hooks.json"
# The launcher arguments hooks/hooks.json registers per event. Codex may report the
# command with ${PLUGIN_ROOT} left as written or already expanded to an absolute path;
# the script and its argument are pinned either way.
HOOKS_COMMAND_ARGS = {
    "preToolUse": "pre-tool-use",
    "postToolUse": "tool-outcome",
    "userPromptSubmit": "user-prompt-submit",
    "sessionStart": "session-start",
    "stop": "stop",
}
HOOKS_COMMAND_RE = re.compile(
    r'^sh "(?:\$\{PLUGIN_ROOT\}|/[^"\n]+)/hooks/run-hook\.sh" (pre-tool-use|tool-outcome|user-prompt-submit|session-start|stop)\Z'
)
# Required events: hooks mode refuses to enable without them.
HOOKS_EVENTS = {"preToolUse": "pre_tool_use", "postToolUse": "post_tool_use"}
# Optional events (session modes & Stop hook): trusted, with the same
# key, command and hash checks, when Codex lists them; an older plugin without them
# still enables hooks mode.
HOOKS_OPTIONAL_EVENTS = {
    "userPromptSubmit": "user_prompt_submit",
    "sessionStart": "session_start",
    "stop": "stop",
}
HOOKS_LIST_TIMEOUT_SECONDS = 20.0
HOOKS_MAX_LIST_BYTES = 2 * 1024 * 1024
HOOKS_HASH_RE = re.compile(r"^sha256:[0-9a-f]{64}\Z")
# Codex 0.166 reports plugin hooks as the spec hash and the content hash separated by
# exactly one slash. Accept that form alongside the legacy single hash, nothing else.
HOOKS_COMPOUND_HASH_RE = re.compile(r"^sha256:[0-9a-f]{64}/sha256:[0-9a-f]{64}\Z")
HOOKS_KEY_RE = re.compile(r"^[A-Za-z0-9_.@:/+-]{1,300}$")
# Total wall-clock budget of one PreToolUse hook run at the proxy's T = 240 s (the hook moves
# it with T, up to 3,590 s; hooks.json allows 3,600 s). 870 before 0.4.21, which the hook
# reads as this default.
HOOKS_DEFAULT_TIMEOUT_SECONDS = 1100
# Stale-trust A2 (plan codex-stale-trust.md §3-§4): every enable checks the installed plugin's
# files against the package the proxy serves (`GET /v1/hooks/plugin-digest`, A1), since
# everything under a Codex home is agent-writable. The digest rule is a contract with the
# proxy (mw-dashboard `plugin_files_digest`): sha256 over one "path\tsha256\n" line per file,
# in path order.
PLUGIN_DIGEST_FORMAT = "sha256-lines-v1"
PLUGIN_DIGEST_PATH = "/v1/hooks/plugin-digest?client=codex"
PLUGIN_DIGEST_TIMEOUT_SECONDS = 5.0
PLUGIN_DIGEST_MAX_BYTES = 256 * 1024
PLUGIN_ROOT_MAX_FILES = 256
PLUGIN_ROOT_MAX_BYTES = 16 * 1024 * 1024
HOOKS_ROOT_RE = re.compile(r'^sh "(/[^"\n]+)/hooks/run-hook\.sh" ')
SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}\Z")
SHOWN_VERSION_RE = re.compile(r"^[0-9A-Za-z.+-]{1,40}\Z")


def _hooks_state_path(paths: Paths) -> Path:
    return paths.managed / HOOKS_STATE_NAME


def _hooks_key_path(paths: Paths) -> Path:
    return paths.managed / HOOKS_KEY_NAME


def _hook_trust_fields(digest: Any) -> dict[str, str] | None:
    """The config.toml trust fields a reported hooks/list currentHash requires.

    A modern hash carries the spec hash and the content hash; trusting only one
    of them would silently discard content trust, so both are persisted. A legacy
    single hash keeps its historical sole ``trusted_hash`` field, and a fresh
    legacy report never strips content trust that the managed block already
    records (``_content_trust_downgrade``). Malformed, partial or extra
    components return None and are refused by every caller.
    """
    if not isinstance(digest, str):
        return None
    if HOOKS_COMPOUND_HASH_RE.match(digest):
        spec_hash, content_hash = digest.split("/")
        return {"trusted_hash": spec_hash, "trusted_content_hash": content_hash}
    if HOOKS_HASH_RE.match(digest):
        return {"trusted_hash": digest}
    return None


def _hook_trust_current(entry: Any, fields: Mapping[str, str] | None) -> bool:
    """Whether a hooks.state entry grants exactly the fields the current hash needs."""
    return (
        isinstance(entry, dict)
        and isinstance(fields, dict)
        and bool(fields)
        and all(entry.get(name) == value for name, value in fields.items())
    )


def _find_codex_binary(explicit: str | None) -> str:
    # R7-6: reject untrusted caller-supplied codex_bin; only operator env or PATH.
    if explicit:
        raise _error("invalid_arguments", "caller-supplied codex_bin is not allowed; configure MODELWARDEN_CODEX_BIN")
    env_bin = os.environ.get("MODELWARDEN_CODEX_BIN")
    if env_bin:
        path = Path(env_bin).expanduser()
        if not path.is_absolute() or not path.is_file() or not os.access(path, os.X_OK):
            raise _error("codex_not_found", "MODELWARDEN_CODEX_BIN must be the absolute path of an executable Codex binary")
        return str(path)
    from shutil import which

    found = which("codex")
    if not found:
        raise _error(
            "codex_not_found",
            "the Codex binary is not on PATH; configure MODELWARDEN_CODEX_BIN",
        )
    return found


def _hooks_list_via_app_server(codex_bin: str, codex_home: Path, cwd: str, timeout: float) -> list[dict[str, Any]]:
    """Ask the stock ``codex app-server`` (stdio, offline) which hooks it discovers and
    their keys/hashes. Returns the hook entries of the first cwd."""
    import selectors
    import subprocess

    env = {key: os.environ[key] for key in ("PATH", "HOME", "LANG") if key in os.environ}
    env["CODEX_HOME"] = str(codex_home)
    try:
        process = subprocess.Popen(
            [codex_bin, "app-server"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            env=env,
            cwd=cwd,
            text=True,
            start_new_session=True,
        )
    except OSError as exc:
        raise _error("codex_unavailable", "the Codex app-server could not be started") from exc
    deadline = time.monotonic() + timeout
    selector = selectors.DefaultSelector()
    try:
        assert process.stdin is not None and process.stdout is not None
        selector.register(process.stdout, selectors.EVENT_READ)

        def send(message: dict[str, Any]) -> None:
            process.stdin.write(json.dumps(message) + "\n")  # type: ignore[union-attr]
            process.stdin.flush()  # type: ignore[union-attr]

        # Read raw bytes into our own line buffer. A buffered readline() can pull
        # several lines into Python's buffer at once; select() on the descriptor then
        # waits for bytes that already arrived and the answer is missed until the
        # deadline. Waiting only when no complete line is buffered avoids that.
        stdout_fd = process.stdout.fileno()
        pending = bytearray()
        total_bytes = 0

        def read_line() -> bytes:
            nonlocal total_bytes
            while True:
                newline = pending.find(b"\n")
                if newline >= 0:
                    line = bytes(pending[: newline + 1])
                    del pending[: newline + 1]
                    return line
                if total_bytes > HOOKS_MAX_LIST_BYTES or len(pending) > HOOKS_MAX_LIST_BYTES:
                    raise _error("codex_unavailable", "the Codex app-server answer is too large")
                remaining = deadline - time.monotonic()
                if remaining <= 0 or not selector.select(remaining):
                    raise _error("timeout", "the Codex app-server did not answer hooks/list in time")
                chunk = os.read(stdout_fd, 65536)
                if not chunk:
                    rest = bytes(pending)
                    pending.clear()
                    return rest
                total_bytes += len(chunk)
                if total_bytes > HOOKS_MAX_LIST_BYTES:
                    raise _error("codex_unavailable", "the Codex app-server answer is too large")
                pending.extend(chunk)

        def read_response(wanted: int) -> dict[str, Any]:
            # R7-14: enforce HOOKS_MAX_LIST_BYTES as raw bytes before decoding.
            received = 0
            while True:
                raw_line = read_line()
                if not raw_line:
                    raise _error("codex_unavailable", "the Codex app-server closed before answering hooks/list")
                received += len(raw_line)
                if received > HOOKS_MAX_LIST_BYTES:
                    raise _error("codex_unavailable", "the Codex app-server answer is too large")
                try:
                    message = json.loads(raw_line.decode("utf-8", "replace"))
                except ValueError:
                    continue
                if isinstance(message, dict) and message.get("id") == wanted:
                    return message

        send({"id": 1, "method": "initialize", "params": {"clientInfo": {"name": "modelwarden-codex", "version": "1"}, "capabilities": {"experimentalApi": True}}})
        read_response(1)
        send({"method": "initialized"})
        send({"id": 2, "method": "hooks/list", "params": {"cwds": [cwd]}})
        message = read_response(2)
    except BrokenPipeError as exc:
        raise _error("codex_unavailable", "the Codex app-server closed unexpectedly") from exc
    finally:
        selector.close()
        try:
            process.kill()
        except OSError:
            pass
        try:
            process.wait(timeout=5)
        except Exception:  # noqa: BLE001
            pass
        for stream in (process.stdin, process.stdout):
            try:
                if stream is not None:
                    stream.close()
            except OSError:
                pass
    result = message.get("result")
    data = result.get("data") if isinstance(result, dict) else None
    if not isinstance(data, list) or not data or not isinstance(data[0], dict) or not isinstance(data[0].get("hooks"), list):
        raise _error("codex_unavailable", "the Codex app-server returned an unexpected hooks/list answer")
    return [entry for entry in data[0]["hooks"] if isinstance(entry, dict)]


# Replaceable in tests; production uses the stock app-server.
_hooks_list_runner = _hooks_list_via_app_server


def _plugin_hook_entries(entries: list[dict[str, Any]]) -> list[tuple[str, str]]:
    """(key, currentHash) of THIS plugin's PreToolUse and PostToolUse hooks, and of its
    UserPromptSubmit and SessionStart hooks (session modes) when Codex lists them.

    Only entries of the exact plugin id (``modelwarden-codex@modelwarden-codex-local``)
    count: a same-named plugin from another marketplace is ignored. For our id the key,
    the launcher command and the hash (legacy single or modern spec/content compound)
    must be exactly what the shipped hooks.json registers, and each event must appear
    once; anything else is refused rather than trusted."""
    plugin_events = {**HOOKS_EVENTS, **HOOKS_OPTIONAL_EVENTS}
    found: dict[str, tuple[str, str]] = {}
    for entry in entries:
        if entry.get("source") != "plugin" or entry.get("pluginId") != HOOKS_PLUGIN_ID:
            continue
        event = entry.get("eventName")
        # Membership must never see an unhashable event name: a list/dict from a
        # buggy or hostile app-server answer is "not one of our events", not a
        # TypeError escaping the bounded ControllerError contract. A malformed
        # name for an event we require leaves it undiscovered and therefore a
        # bounded hooks_not_discovered error, never a traceback.
        if not isinstance(event, str) or event not in plugin_events:
            continue
        key, digest, command = entry.get("key"), entry.get("currentHash"), entry.get("command")
        if not isinstance(key, str) or not HOOKS_KEY_RE.match(key) or _hook_trust_fields(digest) is None:
            raise _error("hooks_invalid", "Codex reported an unusable hook key or hash")
        if key != f"{HOOKS_PLUGIN_ID}:{HOOKS_RELATIVE_PATH}:{plugin_events[event]}:0:0":
            raise _error("hooks_invalid", "Codex reported an unexpected hook key for the ModelWarden plugin")
        matched = HOOKS_COMMAND_RE.match(command) if isinstance(command, str) else None
        if matched is None or matched.group(1) != HOOKS_COMMAND_ARGS[event]:
            raise _error("hooks_invalid", "Codex reported an unexpected hook command for the ModelWarden plugin")
        if event in found:
            raise _error("hooks_invalid", "Codex reported the ModelWarden plugin's hook more than once")
        found[event] = (key, digest)
    missing = sorted(set(HOOKS_EVENTS) - set(found))
    if missing:
        raise _error(
            "hooks_not_discovered",
            f"Codex does not list the hooks of {HOOKS_PLUGIN_ID} yet; install the plugin from the ModelWarden "
            "marketplace, make sure hooks are enabled, and start a new Codex process before enabling hooks mode",
        )
    return [found[event] for event in sorted(found)]


def _hooks_block(entries: list[tuple[str, str]]) -> str:
    lines = [HOOKS_BEGIN_MARKER]
    for index, (key, digest) in enumerate(sorted(entries)):
        fields = _hook_trust_fields(digest)
        if fields is None:
            raise _error("hooks_invalid", "Codex reported an unusable hook hash")
        if index:
            lines.append("")
        lines.append(f'[hooks.state."{key}"]')
        for name, value in fields.items():
            lines.append(f'{name} = "{value}"')
    lines.append(HOOKS_END_MARKER)
    return "\n".join(lines) + "\n"


def _is_managed_hooks_state_header(segs: tuple[str, ...]) -> bool:
    """Return True only for ModelWarden's own `[hooks.state."..."]` trust tables.

    Third-party hook trust entries (such as user `~/.codex/hooks.json:...`,
    `vendor-a@example:...`, `vendor-b@local:...`, or any other non-ModelWarden qualified
    hook key) are evacuated outside the managed fence so refreshing, disabling,
    or uninstalling ModelWarden hooks never clobbers sibling hooks.
    """
    if len(segs) != 3 or segs[0] != "hooks" or segs[1] != "state":
        return False
    key = segs[2]
    if key.startswith(f"{HOOKS_PLUGIN_ID}:"):
        return True
    return not any(ch in key for ch in (":", "/", "\\", "@"))


def _split_hooks_block(text: str) -> tuple[str, str | None]:
    """(text without the managed hooks block, the block or None). Refuses a damaged block."""
    lines = text.splitlines(keepends=True)
    begins = [i for i, line in enumerate(lines) if line.strip() == HOOKS_BEGIN_MARKER]
    ends = [i for i, line in enumerate(lines) if line.strip() == HOOKS_END_MARKER]
    if not begins and not ends:
        return text, None
    if len(begins) != 1 or len(ends) != 1 or ends[0] < begins[0]:
        raise _error("config_conflict", "the managed ModelWarden hooks block in config.toml is damaged; fix it by hand or remove its marker lines")
    start, end = begins[0], ends[0]
    block, foreign = _evacuate_foreign_tables(
        "".join(lines[start : end + 1]),
        HOOKS_BEGIN_MARKER,
        HOOKS_END_MARKER,
        _is_managed_hooks_state_header,
    )
    # Drop one blank line that separated the block from the content above it.
    if start > 0 and lines[start - 1].strip() == "":
        start -= 1
    return _append_toml_section("".join(lines[:start] + lines[end + 1 :]), foreign), block


def _trusted_hooks(parsed: Mapping[str, Any]) -> dict[str, Any]:
    hooks = parsed.get("hooks")
    state = hooks.get("state") if isinstance(hooks, dict) else None
    return dict(state) if isinstance(state, dict) else {}


def _content_trust_downgrade(old_block: str | None, entries: list[tuple[str, str]]) -> list[str]:
    """Keys whose managed block holds content trust that a fresh report cannot confirm.

    Codex 0.166 lists a spec hash and a content hash; older listings report the
    single legacy hash only. Re-rendering a modern managed block from a legacy
    report would silently drop ``trusted_content_hash``, so that downgrade is
    refused instead of written. A key the fresh report no longer lists at all is
    not a downgrade: that hook is gone and its trust is pruned as before, and a
    modern report keeps its content trust for the reviewed managed refresh.

    A managed block that is not standalone TOML is hand-damaged: the check cannot
    tell whether content trust would be discarded, so it fails closed with a
    bounded ``config_conflict`` instead of guessing.
    """
    if old_block is None:
        return []
    try:
        recorded = _trusted_hooks(_parse_config(old_block))
    except ControllerError as exc:
        raise _error(
            "config_conflict",
            "the managed ModelWarden hooks block in config.toml is not valid on its own; review it by hand before "
            "enabling hooks mode",
        ) from exc
    reported = {key: _hook_trust_fields(digest) for key, digest in entries}
    downgraded: list[str] = []
    for key, entry in recorded.items():
        if not isinstance(entry, dict) or not isinstance(entry.get("trusted_content_hash"), str):
            continue
        if not entry.get("trusted_content_hash"):
            continue
        fields = reported.get(key)
        if fields is None or "trusted_content_hash" in fields:
            continue
        downgraded.append(key)
    return sorted(downgraded)


def _render_hooks_config(text: str, entries: list[tuple[str, str]]) -> str:
    stripped, old_block = _split_hooks_block(text)
    outside = _trusted_hooks(_parse_config(stripped))
    needed: list[tuple[str, str]] = []
    for key, digest in entries:
        fields = _hook_trust_fields(digest)
        if fields is None:
            raise _error("hooks_invalid", "Codex reported an unusable hook hash")
        existing = outside.get(key)
        if existing is None:
            needed.append((key, digest))
        elif _hook_trust_current(existing, fields):
            continue                                  # already trusted by hand with the same hash(es)
        else:
            raise _error("config_conflict", "config.toml already holds a different hooks.state entry for a ModelWarden hook; remove it or review it in Codex first")
    downgraded = _content_trust_downgrade(old_block, entries)
    if downgraded:
        # Refuse before any write: the config, its backup and the hooks state stay
        # exactly as they were, and the existing content trust stays in force.
        raise _error(
            "config_conflict",
            "Codex now reports the ModelWarden hooks with a single hash; enabling would discard the content trust recorded "
            "in config.toml. Restore the Codex version that reported the content hash, or switch hooks mode to proxy and "
            "enable again to trust the hooks from scratch. Content trust at risk: " + ", ".join(downgraded),
        )
    if not needed:
        return stripped
    separator = "" if not stripped or stripped.endswith("\n\n") else ("\n" if stripped.endswith("\n") else "\n\n")
    rendered = stripped + separator + _hooks_block(needed)
    parsed = _trusted_hooks(_parse_config(rendered))
    for key, digest in needed:
        entry = parsed.get(key)
        if not _hook_trust_current(entry, _hook_trust_fields(digest)):
            raise _error("config_error", "the rendered Codex config did not keep the hook trust entries")
    return rendered


def _hooks_state_document(
    mode: str,
    base_url: str,
    fail_open: bool,
    keys: list[str],
    timeout_seconds: int,
    *,
    plugin_version: str | None = None,
    hooks_digest: str | None = None,
) -> bytes:
    document = {
        "schema_version": HOOKS_SCHEMA_VERSION,
        "mode": mode,
        "base_url": base_url,
        "fail_open": fail_open,
        "timeout_seconds": timeout_seconds,
        "trusted_hooks": sorted(keys),
    }
    # Optional schema-1 keys (plan §5, shared with codex-hooks-windows.md): what was verified at
    # enable. Readers that predate them ignore them; the hook reads only mode and the transport keys.
    if plugin_version is not None:
        document["plugin_version"] = plugin_version
    if hooks_digest is not None:
        document["hooks_digest"] = hooks_digest
    return (json.dumps(document, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")


def _read_hooks_state(paths: Paths) -> dict[str, Any] | None:
    raw = _read_bounded(_hooks_state_path(paths), 64 * 1024, missing_ok=True)
    if raw is None:
        return None
    try:
        value = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise _error("state_error", "ModelWarden hooks-mode state is not valid JSON") from exc
    if not isinstance(value, dict) or value.get("schema_version") != HOOKS_SCHEMA_VERSION:
        raise _error("state_error", "ModelWarden hooks-mode state has an unsupported schema")
    if value.get("mode") not in HOOKS_MODES:
        raise _error("state_error", "ModelWarden hooks-mode state has an invalid mode")
    if not isinstance(value.get("fail_open"), bool):
        raise _error("state_error", "ModelWarden hooks-mode state has an invalid fail_open flag")
    if _hook_base_url(value.get("base_url"), require_pinned_remote=False) is None:
        raise _error("state_error", "ModelWarden hooks-mode state has an invalid base_url")
    timeout_seconds = value.get("timeout_seconds")
    if isinstance(timeout_seconds, bool) or not isinstance(timeout_seconds, int) or timeout_seconds <= 0:
        raise _error("state_error", "ModelWarden hooks-mode state has an invalid timeout_seconds value")
    trusted_hooks = value.get("trusted_hooks")
    if not isinstance(trusted_hooks, list) or not all(isinstance(item, str) for item in trusted_hooks):
        raise _error("state_error", "ModelWarden hooks-mode state has an invalid trusted_hooks list")
    return value


def _hooks_disable_locked(paths: Paths) -> dict[str, Any]:
    """Remove the managed trust block and the hooks state/key files. Idempotent."""
    raw, text, _parsed = _read_config(paths, paths.root_config)
    stripped, block = _split_hooks_block(text)
    removed_block = block is not None
    backup: str | None = None
    if removed_block:
        snapshot = _snapshot_file(paths.root_config, 4 * 1024 * 1024)
        _require_path_unchanged(paths.root_config, raw)
        _parse_config(stripped)
        backup = _backup_from_result(
            _write_config_path(paths.root_config, stripped.encode("utf-8"), expected=snapshot, mode=snapshot.mode if snapshot.existed else 0o600)
        )
    removed_files = False
    for target in (_hooks_state_path(paths), _hooks_key_path(paths)):
        if _regular_file(target, missing_ok=True) is not None:
            _remove_regular_file(target)
            removed_files = True
    return {"removed": removed_block or removed_files, "trust_block_removed": removed_block, "config_backup": backup}


def hooks_disable(*, codex_home: str | Path | None = None, deadline: float | None = None) -> dict[str, Any]:
    paths = _paths(codex_home)
    _check_deadline(deadline)
    if not paths.codex_home.exists() or (
        not paths.managed.exists() and _regular_file(paths.root_config, missing_ok=True) is None
    ):
        return {"removed": False, "trust_block_removed": False, "config_backup": None}
    # R11-41: always acquire the controller lock before deciding whether anything exists to remove.
    _ensure_directory(paths.codex_home)
    _ensure_directory(paths.managed)
    with _locked(paths, deadline=deadline):
        _check_deadline(deadline)
        return _hooks_disable_locked(paths)


def hooks_mode(
    *,
    mode: str,
    base_url: str = DEFAULT_BASE_URL,
    codex_bin: str | None = None,
    fail_open: bool = False,
    codex_home: str | Path | None = None,
    timeout: float = HOOKS_LIST_TIMEOUT_SECONDS,
    deadline: float | None = None,
) -> dict[str, Any]:
    """Choose how ModelWarden protects Codex: ``proxy`` (profile only; hooks off),
    ``hooks`` (hooks without proxying inference) or ``both``; ``status`` reports."""
    if mode not in (*HOOKS_MODES, "status"):
        raise _error("invalid_arguments", "mode must be proxy, hooks, both or status")
    if mode in ("hooks", "both") and _hooks_launcher_unproven():
        # Plan codex-hooks-windows.md I0: refused before any check or write.
        raise _error(
            "hooks_launcher_unproven",
            f"hooks mode is not available here: {HOOKS_LAUNCHER_UNPROVEN_REASON}",
        )
    paths = _paths(codex_home)
    _check_deadline(deadline)
    if mode == "status":
        return _hooks_status(paths, codex_bin=codex_bin, timeout=timeout)
    if mode == "proxy":
        result = hooks_disable(codex_home=codex_home, deadline=deadline)
        return {"ok": True, "action": "hooks_mode", "mode": "proxy", "hooks_enabled": False, "hooks_removed": result["removed"], "restart_required": result["removed"]}
    base = _validate_hooks_base_url(base_url)
    binary = _find_codex_binary(codex_bin)
    _check_deadline(deadline)
    served = _served_plugin_digest(base, _hooks_client_key(paths), _deadline_timeout(PLUGIN_DIGEST_TIMEOUT_SECONDS, deadline))
    # A2's three checks narrow, not close, the race with an agent that swaps the files: before
    # Codex hashes them (hooks/list), after, and just before the config write (so a refusal
    # never leaves a half-done enable). A later swap is caught by Codex's own hash.
    early_root = _installed_plugin_root(paths, None, strict=False)
    if early_root is not None:
        _verify_installed_plugin(early_root, served)
    raw_entries = _hooks_list_runner(binary, paths.codex_home, os.getcwd(), _deadline_timeout(timeout, deadline))
    entries = _plugin_hook_entries(raw_entries)
    root = _installed_plugin_root(paths, raw_entries, strict=True)
    verified = _verify_installed_plugin(root, served)
    _ensure_directory(paths.codex_home)
    _ensure_directory(paths.managed)
    with _locked(paths, deadline=deadline):
        _check_deadline(deadline)
        raw, text, _parsed = _read_config(paths, paths.root_config)
        rendered = _render_hooks_config(text, entries)
        _verify_installed_plugin(root, served)
        key_value = (os.environ.get("MODELWARDEN_CLIENT_API_KEY") or "").strip()
        if key_value:
            _validate_http_bearer(key_value, "MODELWARDEN_CLIENT_API_KEY")
        key_bytes = (key_value + "\n").encode("ascii") if key_value else b""
        if key_value and len(key_bytes) > MAX_CREDENTIAL_BYTES:
            raise _error("credential_error", "MODELWARDEN_CLIENT_API_KEY exceeds its size bound")
        rendered_bytes = rendered.encode("utf-8")
        if len(rendered_bytes) > MAX_CONFIG_BYTES:
            raise _error("config_error", "rendered Codex root config exceeds its size bound")
        state_bytes = _hooks_state_document(
            mode,
            base,
            bool(fail_open),
            [key for key, _ in entries],
            HOOKS_DEFAULT_TIMEOUT_SECONDS,
            plugin_version=served["plugin_version"],
            hooks_digest=_plugin_files_digest(verified),
        )
        if len(state_bytes) > HOOK_MAX_STATE_BYTES:
            raise _error("state_error", "ModelWarden hooks-mode state exceeds its size bound")
        key_path = _hooks_key_path(paths)
        state_path = _hooks_state_path(paths)
        snapshots = {
            paths.root_config: _snapshot_file(paths.root_config, MAX_CONFIG_BYTES),
            key_path: _snapshot_file(key_path, MAX_CREDENTIAL_BYTES),
            state_path: _snapshot_file(state_path, HOOK_MAX_STATE_BYTES),
        }
        desired: dict[Path, FileSnapshot] = {
            state_path: FileSnapshot(existed=True, content=state_bytes, mode=0o600),
        }
        if rendered != text:
            desired[paths.root_config] = FileSnapshot(
                existed=True,
                content=rendered_bytes,
                mode=snapshots[paths.root_config].mode if snapshots[paths.root_config].existed else 0o600,
            )
        if key_value:
            desired[key_path] = FileSnapshot(existed=True, content=key_bytes, mode=0o600)
        created_backups: dict[Path, FileSnapshot] = {}
        published: dict[Path, FileSnapshot] = {}
        backup: str | None = None
        try:
            if rendered != text:
                _require_path_unchanged(paths.root_config, raw)
                root_result = _write_config_path(
                    paths.root_config,
                    rendered_bytes,
                    expected=snapshots[paths.root_config],
                    mode=snapshots[paths.root_config].mode if snapshots[paths.root_config].existed else 0o600,
                )
                _track_created_backup(created_backups, root_result, MAX_CONFIG_BYTES)
                _capture_published(published, paths.root_config, MAX_CONFIG_BYTES)
                backup = _backup_from_result(root_result)
            if key_value:
                _atomic_private_write(key_path, key_bytes, 0o600, expected=snapshots[key_path])
                _capture_published(published, key_path, MAX_CREDENTIAL_BYTES)
                key_written = True
            else:
                key_written = snapshots[key_path].existed
            _atomic_private_write(state_path, state_bytes, 0o600, expected=snapshots[state_path])
            _capture_published(published, state_path, HOOK_MAX_STATE_BYTES)
        except (ControllerError, OSError) as original_error:
            try:
                _restore_snapshots(
                    snapshots,
                    created_backups=created_backups,
                    published=published,
                    desired=desired,
                )
            except ControllerError as rollback_error:
                raise rollback_error from original_error
            if isinstance(original_error, ControllerError):
                raise
            raise _error("filesystem_error", "ModelWarden hooks-mode enable failed") from original_error
    return {
        "ok": True,
        "action": "hooks_mode",
        "mode": mode,
        "hooks_enabled": True,
        "trusted_hooks": len(entries),
        "plugin_verified": True,
        "plugin_version": served["plugin_version"],
        "fail_open": bool(fail_open),
        "client_key_stored": key_written,
        "config_backup": backup,
        "native_config_changed": rendered != text,
        "restart_required": True,
        "new_thread_required": True,
    }


def _is_loopback_host(hostname: str) -> bool:
    host = hostname.lower().strip("[]").rstrip(".")
    if host in {"localhost", "::1"}:
        return True
    parts = host.split(".")
    if (
        len(parts) == 4
        and all(re.fullmatch(r"0|[1-9][0-9]{0,2}", p) and int(p) <= 255 for p in parts)
        and parts[0] == "127"
    ):
        return True
    return False


def _validate_hooks_base_url(value: str) -> str:
    parts = urlsplit(value)
    if (
        parts.scheme not in ("http", "https")
        or not parts.hostname
        or parts.username
        or parts.password
        or "@" in parts.netloc
        or parts.query
        or parts.fragment
    ):
        raise _error("invalid_arguments", "the ModelWarden proxy address is not a plain http(s) URL")
    if parts.scheme == "http" and not _is_loopback_host(parts.hostname):
        raise _error("invalid_arguments", "non-loopback ModelWarden proxy addresses must use https://")
    base = value.rstrip("/")
    return base[:-3] if base.endswith("/v1") else base


def _origin_key(value: str) -> tuple[str, str, int] | None:
    parts = urlsplit(value)
    if (
        parts.scheme not in ("http", "https")
        or not parts.hostname
        or parts.username
        or parts.password
        or "@" in parts.netloc
        or parts.query
        or parts.fragment
    ):
        return None
    try:
        port = parts.port or (443 if parts.scheme == "https" else 80)
    except ValueError:
        return None
    return (parts.scheme.lower(), parts.hostname.lower(), port)


def _trusted_hook_origins(environ: Mapping[str, str] | None = None) -> set[tuple[str, str, int]]:
    """Origins explicitly configured by the operator (env, verified settings file, or verified discovery)."""
    env = os.environ if environ is None else environ
    origins: set[tuple[str, str, int]] = set()
    for key in ("MODELWARDEN_URL", "MODELWARDEN_BASE_URL"):
        raw = (env.get(key) or "").strip()
        if raw:
            origin = _origin_key(raw)
            if origin is not None:
                origins.add(origin)
    raw_urls = (env.get("MODELWARDEN_URLS") or "").strip()
    if raw_urls:
        for piece in raw_urls.split(","):
            piece = piece.strip()
            if piece:
                origin = _origin_key(piece)
                if origin is not None:
                    origins.add(origin)
    try:
        rules = _hook_rules()
        settings_doc = rules._read_settings_file(env)
        if isinstance(settings_doc, dict):
            raw_base = settings_doc.get("base_url") or settings_doc.get("baseUrl")
            if isinstance(raw_base, str):
                origin = _origin_key(raw_base.strip())
                if origin is not None:
                    origins.add(origin)
            raw_eps = settings_doc.get("endpoints")
            if isinstance(raw_eps, list):
                for item in raw_eps:
                    if isinstance(item, Mapping):
                        ep_url = item.get("base_url") or item.get("baseUrl")
                        if isinstance(ep_url, str):
                            origin = _origin_key(ep_url.strip())
                            if origin is not None:
                                origins.add(origin)
        discovery = rules.read_discovery(env)
        if isinstance(discovery, dict):
            if isinstance(discovery.get("base_url"), str):
                origin = _origin_key(discovery["base_url"])
                if origin is not None:
                    origins.add(origin)
            for ep in discovery.get("endpoints") or ():
                if isinstance(ep, Mapping) and isinstance(ep.get("base_url"), str):
                    origin = _origin_key(ep["base_url"])
                    if origin is not None:
                        origins.add(origin)
    except Exception:
        pass
    return origins


def _hooks_ssl_context(environ: Mapping[str, str] | None = None, home: Path | None = None) -> ssl.SSLContext:
    """Build an SSLContext using any configured custom CA cert (pinned exclusively without merging OS roots)."""
    env = os.environ if environ is None else environ
    ca_spec: str | None = None
    for key in ("MODELWARDEN_CA_CERT", "MODELWARDEN_CA_CERT_PATH"):
        raw = (env.get(key) or "").strip()
        if raw:
            ca_spec = raw
            break
    if ca_spec is None:
        try:
            rules = _hook_rules()
            settings_doc = rules._read_settings_file(env)
            if isinstance(settings_doc, dict):
                raw_ca = settings_doc.get("ca_cert_path") or settings_doc.get("caCert")
                if isinstance(raw_ca, str) and raw_ca.strip():
                    ca_spec = raw_ca.strip()
            if ca_spec is None:
                discovery = rules.read_discovery(env)
                if isinstance(discovery, dict):
                    raw_ca = discovery.get("ca_cert")
                    if isinstance(raw_ca, str) and raw_ca.strip():
                        ca_spec = raw_ca.strip()
        except Exception:
            pass
    if ca_spec is None and home is not None:
        try:
            raw = _owned_file_bytes(home / "modelwarden" / HOOKS_STATE_NAME, HOOK_MAX_STATE_BYTES, private=False)
            if raw is not None:
                doc = json.loads(raw.decode("utf-8"))
                if isinstance(doc, dict):
                    raw_ca = doc.get("ca_cert_path") or doc.get("caCert")
                    if isinstance(raw_ca, str) and raw_ca.strip():
                        ca_spec = raw_ca.strip()
        except Exception:
            pass
    if not ca_spec:
        return ssl.create_default_context()
    try:
        return _hook_rules().load_ca_cert(ca_spec)
    except Exception as exc:
        raise _error("invalid_arguments", f"the ModelWarden CA certificate could not be loaded: {exc}") from exc


def _store_hooks_key(paths: Paths) -> bool:
    """Keep the proxy client key for the hook in an owner-only file when it is
    supplied through MODELWARDEN_CLIENT_API_KEY; never overwritten with nothing."""
    value = (os.environ.get("MODELWARDEN_CLIENT_API_KEY") or "").strip()
    if not value:
        return _regular_file(_hooks_key_path(paths), missing_ok=True) is not None
    _validate_http_bearer(value, "MODELWARDEN_CLIENT_API_KEY")
    _atomic_private_write(_hooks_key_path(paths), (value + "\n").encode("ascii"), 0o600)
    return True


# The hook's own file rules (modelwarden_hook.py `_owned_private_text`, KEY_FILES and its bounds).
# Whatever sends the client key to the state's proxy address reads both the way the hook does,
# so it never sends the key where the hook would not.
HOOK_KEY_FILES = ("hooks-client-key", "client-api-key")
HOOK_MAX_STATE_BYTES = 64 * 1024
HOOK_MAX_KEY_BYTES = 16 * 1024


_HOOK_RULES: Any = None


def _hook_rules() -> Any:
    """Load the hook's own Windows file rule (modelwarden_hook.py) from this plugin's hooks/ folder
    so the controller and the hook enforce the same ACL policy. Bytecode is never written because
    adding extra files under the plugin cache invalidates Codex's hook verification."""
    global _HOOK_RULES
    if _HOOK_RULES is None:
        path = Path(__file__).resolve().parent.parent / "hooks" / "modelwarden_hook.py"
        spec = importlib.util.spec_from_file_location("modelwarden_hook_rules", path)
        if spec is None or spec.loader is None:
            raise _error("state_error", "the hook's file rule could not be loaded")
        module = importlib.util.module_from_spec(spec)
        previous = sys.dont_write_bytecode
        sys.dont_write_bytecode = True
        try:
            spec.loader.exec_module(module)
        finally:
            sys.dont_write_bytecode = previous
        _HOOK_RULES = module
    return _HOOK_RULES


def _owned_file_bytes(path: Path, limit: int, *, private: bool) -> bytes | None:
    """A small file that must belong to the current user and not be writable (state) or readable
    (secret) by others, opened without following a link: None when missing; a refusal raises.
    On Windows the hook's own owner and DACL rule decides (D6)."""
    hook = _hook_rules() if _on_windows() else None
    try:
        if hook is not None:
            descriptor = hook.windows_file_descriptor(path)
        else:
            descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise _error("state_error", f"{path.name} can't be opened safely (a link, or unreadable)") from exc
    except Exception as exc:  # the hook's HookFailure: a link or junction, or not a regular file
        raise _error("state_error", f"{path.name} can't be opened safely ({exc})") from exc
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode):
            raise _error("state_error", f"{path.name} is not a regular file")
        if hook is not None:
            refusal = hook.windows_descriptor_refusal(path.name, descriptor, private=private)
            if refusal is not None:
                raise _error("state_error", refusal)
        else:
            if hasattr(os, "getuid") and info.st_uid != os.getuid():
                raise _error("state_error", f"{path.name} is owned by another user")
            if info.st_mode & (0o077 if private else 0o022):
                raise _error("state_error", f"{path.name} is accessible to other users")
        if info.st_size > limit:
            raise _error("state_error", f"{path.name} is too large")
        with os.fdopen(descriptor, "rb", closefd=False) as handle:
            value = handle.read(limit + 1)
    finally:
        os.close(descriptor)
    if len(value) > limit:
        raise _error("state_error", f"{path.name} is too large")
    return value


def _hooks_client_key(paths: Paths) -> str | None:
    """The client key, found as the hook finds it: MODELWARDEN_CLIENT_API_KEY, else the first stored
    key file, read with the hook's rules (owner, 0600, no link). Never returned or printed."""
    value = (os.environ.get("MODELWARDEN_CLIENT_API_KEY") or "").strip()
    if not value:
        for name in HOOK_KEY_FILES:
            raw = _owned_file_bytes(paths.managed / name, HOOK_MAX_KEY_BYTES, private=True)
            value = raw.decode("utf-8", "replace").strip() if raw else ""
            if value:
                break
    return _validate_http_bearer(value, "the ModelWarden client key") if value else None


def _plugin_files_digest(files: Mapping[str, str]) -> str:
    """The proxy's `plugin_files_digest` rule (sha256-lines-v1); Python's str order is the
    code-point order, which is the UTF-8 byte order the proxy sorts by."""
    lines = "".join(f"{path}\t{files[path]}\n" for path in sorted(files))
    return hashlib.sha256(lines.encode("utf-8")).hexdigest()


def _plugin_files(root: Path) -> dict[str, str]:
    """sha256 of every file of an installed plugin root, as Codex hashes it (probe Q14): bytes
    only, every ``__pycache__`` folder skipped. A link or special file refuses: what Codex makes
    of it is not measured."""
    try:
        top = os.lstat(root)
    except OSError as exc:
        raise _error("hooks_unverified", "the installed ModelWarden plugin folder is missing") from exc
    if not stat.S_ISDIR(top.st_mode):
        raise _error("hooks_unverified", "the installed ModelWarden plugin folder is not a plain folder")
    files: dict[str, str] = {}
    total = 0
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        here = Path(dirpath)
        for name in list(dirnames):
            candidate = here / name
            # R11-43: lstat before any exclusion so a symlink named __pycache__ is rejected.
            info = os.lstat(candidate)
            if stat.S_ISLNK(info.st_mode):
                raise _error("hooks_unverified", f"the installed plugin has a link: {candidate.relative_to(root).as_posix()}")
            if name == "__pycache__" and stat.S_ISDIR(info.st_mode):
                dirnames.remove(name)
        dirnames.sort()
        for name in sorted(filenames):
            path = here / name
            relative = path.relative_to(root).as_posix()
            # R8-47: single O_NOFOLLOW open + fstat instead of lstat-then-read_bytes race.
            if not hasattr(os, "O_NOFOLLOW") and path.is_symlink():
                raise _error("hooks_unverified", f"the installed plugin has a link: {relative}")
            try:
                fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
            except OSError as exc:
                if exc.errno in {getattr(errno, "ELOOP", -1), getattr(errno, "EMLINK", -1), getattr(errno, "EFTYPE", -1)}:
                    raise _error("hooks_unverified", f"the installed plugin has a link: {relative}") from exc
                raise _error("hooks_unverified", f"the installed plugin file cannot be read safely: {relative}") from exc
            try:
                info = os.fstat(fd)
                if not stat.S_ISREG(info.st_mode):
                    raise _error("hooks_unverified", f"the installed plugin has a link or special file: {relative}")
                total += info.st_size
                if len(files) >= PLUGIN_ROOT_MAX_FILES or total > PLUGIN_ROOT_MAX_BYTES:
                    raise _error("hooks_unverified", "the installed plugin folder is larger than any ModelWarden package")
                digest = hashlib.sha256()
                read_bytes_count = 0
                while True:
                    chunk = os.read(fd, 65536)
                    if not chunk:
                        break
                    read_bytes_count += len(chunk)
                    if read_bytes_count > PLUGIN_ROOT_MAX_BYTES:
                        raise _error("hooks_unverified", "the installed plugin folder is larger than any ModelWarden package")
                    digest.update(chunk)
                files[relative] = digest.hexdigest()
            finally:
                os.close(fd)
    return files


def _installed_plugin_root(paths: Paths, entries: list[dict[str, Any]] | None, *, strict: bool) -> Path | None:
    """The installed plugin root Codex runs the hooks from: the folder Codex's own hook commands
    name (Codex expands ${PLUGIN_ROOT}, verified against Codex 0.169/0.172), else the only version
    folder of this plugin in Codex's plugin cache. ``strict=False`` returns None when that can't
    be told yet (the first check, before hooks/list)."""
    named: set[str] = set()
    for entry in entries or []:
        if entry.get("source") != "plugin" or entry.get("pluginId") != HOOKS_PLUGIN_ID:
            continue
        command = entry.get("command")
        matched = HOOKS_ROOT_RE.match(command) if isinstance(command, str) else None
        if matched is not None:
            named.add(matched.group(1))
    if len(named) > 1:
        raise _error(
            "hooks_unverified",
            "Codex lists the ModelWarden hooks from more than one folder; reinstall the plugin, restart Codex, then enable hooks mode again",
        )
    if named:
        return Path(named.pop())
    cache = paths.codex_home / "plugins" / "cache" / HOOKS_MARKETPLACE / HOOKS_PLUGIN_NAME
    try:
        versions = sorted(item for item in cache.iterdir() if item.is_dir() and not item.is_symlink())
    except OSError:
        versions = []
    if len(versions) == 1:
        return versions[0]
    if not strict:
        return None
    if versions:
        raise _error("hooks_unverified", "more than one copy of the ModelWarden plugin is installed and Codex doesn't say which it runs; reinstall the plugin, then enable hooks mode again")
    raise _error("hooks_unverified", "the ModelWarden plugin is not in Codex's plugin cache; install it from the ModelWarden marketplace, then enable hooks mode again")


def _shown_version(value: Any) -> str | None:
    return value if isinstance(value, str) and SHOWN_VERSION_RE.match(value) else None


def _installed_plugin_version(root: Path) -> str | None:
    try:
        raw = _read_bounded(root / ".codex-plugin" / "plugin.json", 64 * 1024, missing_ok=True)
        value = json.loads(raw.decode("utf-8")) if raw else None
    except (ControllerError, UnicodeDecodeError, ValueError):
        return None
    return _shown_version(value.get("version")) if isinstance(value, dict) else None


def _served_plugin_digest(base: str, key: str | None, timeout: float, *, home: Path | None = None) -> dict[str, Any]:
    """A1's table from the proxy hooks mode uses. Unreachable, refused or malformed refuses the
    enable: hooks mode needs the proxy anyway, so no offline enable is lost."""
    target = urlsplit(base)
    if (
        target.scheme not in ("http", "https")
        or not target.hostname
        or target.username
        or target.password
        or "@" in target.netloc
        or target.query
        or target.fragment
    ):
        raise _error("invalid_arguments", "the ModelWarden proxy address is not a plain http(s) URL")
    try:
        port = target.port or (443 if target.scheme == "https" else 80)
    except ValueError as exc:
        raise _error("invalid_arguments", "the ModelWarden proxy address has an invalid port") from exc
    if target.scheme == "http" and not _is_loopback_host(target.hostname):
        raise _error("invalid_arguments", "non-loopback ModelWarden proxy addresses must use https://")
    headers = {"Accept": "application/json", "Connection": "close"}
    if key is not None:
        headers["Authorization"] = f"Bearer {key}"
    if target.scheme == "https":
        ctx = _hooks_ssl_context(home=home)
        connection: http.client.HTTPConnection = http.client.HTTPSConnection(
            target.hostname, port, timeout=timeout, context=ctx
        )
    else:
        connection = http.client.HTTPConnection(target.hostname, port, timeout=timeout)
    try:
        connection.request("GET", target.path.rstrip("/") + PLUGIN_DIGEST_PATH, headers=headers)
        response = connection.getresponse()
        status_code = response.status
        body = response.read(PLUGIN_DIGEST_MAX_BYTES + 1)
    except (OSError, http.client.HTTPException) as exc:
        raise _error(
            "proxy_unreachable",
            "the ModelWarden proxy is not reachable to verify the plugin's files; start it (hooks mode needs it), then enable hooks mode again",
        ) from exc
    finally:
        connection.close()
    if status_code == 401:
        raise _error("hooks_unverified", "the ModelWarden proxy refused the client key; set MODELWARDEN_CLIENT_API_KEY, then enable hooks mode again")
    if status_code == 404:
        raise _error("hooks_unverified", "this ModelWarden proxy can't verify the plugin's files yet; update ModelWarden, then enable hooks mode again")
    if status_code != 200 or len(body) > PLUGIN_DIGEST_MAX_BYTES:
        raise _error("hooks_unverified", f"the ModelWarden proxy's plugin check answered HTTP {status_code}; enable hooks mode again later")
    try:
        document = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        document = None
    files = document.get("files") if isinstance(document, dict) else None
    if (
        not isinstance(document, dict)
        or document.get("client") != "codex"
        or document.get("digest_format") != PLUGIN_DIGEST_FORMAT
        or _shown_version(document.get("plugin_version")) is None
        or not isinstance(files, dict)
        or not 0 < len(files) <= PLUGIN_ROOT_MAX_FILES
        or not all(isinstance(path, str) and path and isinstance(value, str) and SHA256_HEX_RE.match(value) for path, value in files.items())
        or document.get("hooks_digest") != _plugin_files_digest(files)
    ):
        raise _error("hooks_unverified", "the ModelWarden proxy's plugin check is not one this plugin understands; update the plugin or the proxy so both match")
    return {"plugin_version": document["plugin_version"], "files": dict(files)}


def _verify_installed_plugin(root: Path, served: Mapping[str, Any]) -> dict[str, str]:
    """The installed files must be the served package's, file for file; returns them."""
    disk = _plugin_files(root)
    expected: Mapping[str, str] = served["files"]
    if disk == expected:
        return disk
    installed = _installed_plugin_version(root)
    if installed != served["plugin_version"]:
        raise _error(
            "hooks_skew",
            f"the ModelWarden proxy serves Codex plugin {served['plugin_version']} but {installed or 'another version'} is "
            "installed; update the plugin from the ModelWarden dashboard (or update the proxy) so both match, then enable hooks mode again",
        )
    differing = sorted((set(disk) ^ set(expected)) | {path for path in set(disk) & set(expected) if disk[path] != expected[path]})
    raise _error(
        "hooks_unverified",
        f"the installed plugin's file {differing[0]} differs from the package the ModelWarden proxy serves; reinstall the plugin "
        "from the ModelWarden dashboard, restart Codex, then enable hooks mode again",
    )


# ---------------------------------------------------------------------------
# Stale-trust B0/B1m/B2 (plan codex-stale-trust.md §5). The MCP server is the one ModelWarden
# process Codex starts each session, and Codex starts it even while it skips our hooks (Phase 0
# row MQ1), so the server watches, without asking Codex: at start, its own plugin root against
# the digest recorded at enable (a hint only: the state file is agent-writable) and against the
# package the proxy serves (B0, B0s); then every 60 s, that the root, the hooks state and
# fail_open are as they were (B1m). Red only for a change during the session; whatever can't be
# confirmed is amber; never "on" from the state file alone.
# ---------------------------------------------------------------------------

HOOK_WATCH_INTERVAL_SECONDS = 60.0
HOOK_WATCH_SERVED_TIMEOUT_SECONDS = 2.0
HOOK_LINE_OFF = (
    "ModelWarden hook checks are OFF in this Codex session ({reason}). Restart Codex; if they stay off, "
    "ask to enable ModelWarden hooks mode again (you will be asked to confirm)."
)
# hooks_mode's own words for its Windows refusal (I0), also the watch's amber reason there.
HOOKS_LAUNCHER_UNPROVEN_REASON = (
    "no hook launcher has been proven to start on native Windows yet, and Codex runs a tool call unchecked when its "
    "hook cannot start"
)
HOOK_LINE_UNCONFIRMED = (
    "ModelWarden can't confirm that its hook checks are on in this Codex session ({reason}). "
    "Check with ModelWarden hooks mode status."
)
# Legacy-hash Codex (0.162.1) keeps trusting changed plugin files (one hash, no content half), so
# there a change means changed hook code is running, not that the checks are off (plan §0, r17).
HOOK_LINE_CHANGED_LEGACY = (
    "ModelWarden's hook files changed during this Codex session ({reason}), so its hooks may now run code that "
    "wasn't checked when hooks mode was enabled. Reinstall the plugin from the ModelWarden dashboard, restart "
    "Codex, then enable hooks mode again."
)
HOOK_LINE_CHANGED_UNKNOWN = (
    "ModelWarden hook checks in this Codex session may be OFF or running changed code ({reason}). Restart Codex; "
    "if it persists, reinstall the plugin and enable ModelWarden hooks mode again (you will be asked to confirm)."
)
HOOK_LINE_UNDONE = (
    "ModelWarden can't confirm that its hook checks are on in this Codex session (its files changed during the "
    "session and were changed back). Restart Codex to be sure."
)
HOOK_LINE_FAIL_OPEN = (
    "ModelWarden hook checks in this Codex session now let a call run when its check fails (fail_open was "
    "turned on during this session). If you didn't change it, check with ModelWarden hooks mode status."
)


class HookLine(str):
    """A session line that also carries its B3 wire reason (plan "B3 wire contract v1"). It is a str, so
    it compares, prints and serialises as its text; the reporter reads ``reason``."""

    reason: str

    def __new__(cls, text: str, reason: str) -> "HookLine":
        line = super().__new__(cls, text)
        line.reason = reason
        return line


def hook_line_reason(line: str | None) -> str:
    """The wire reason of a session line; ``none`` for no line."""
    return getattr(line, "reason", "none") if line else "none"


def hook_home(environ: Mapping[str, str]) -> Path | None:
    """The Codex home the hook itself reads (run-hook.sh: CODEX_HOME, else HOME/.codex)."""
    raw = environ.get("CODEX_HOME") or ""
    if raw:
        return Path(raw).expanduser().absolute()
    home = environ.get("HOME") or ""
    return Path(home).absolute() / ".codex" if home else None


def _hook_base_url(
    value: Any,
    *,
    environ: Mapping[str, str] | None = None,
    require_pinned_remote: bool = True,
) -> str | None:
    """The state's proxy address, checked strictly before any watch request or key send:
    plain http(s), no userinfo/'@', no query/fragment, loopback-only http, and (when
    `require_pinned_remote=True`) remote https origins must match an explicit trusted
    setting or verified discovery endpoint."""
    if not isinstance(value, str):
        return None
    parts = urlsplit(value)
    if (
        parts.scheme not in ("http", "https")
        or not parts.hostname
        or parts.username
        or parts.password
        or "@" in parts.netloc
        or parts.query
        or parts.fragment
    ):
        return None
    try:
        port = parts.port or (443 if parts.scheme == "https" else 80)
    except ValueError:
        return None
    if parts.scheme == "http" and not _is_loopback_host(parts.hostname):
        return None
    if require_pinned_remote and not _is_loopback_host(parts.hostname):
        origin = (parts.scheme.lower(), parts.hostname.lower(), port)
        if origin not in _trusted_hook_origins(environ):
            return None
    base = value.rstrip("/")
    return base[:-3] if base.endswith("/v1") else base


def _base_url_pinned_for_key(base: str, *, environ: Mapping[str, str] | None = None) -> bool:
    """True only when `base` matches an explicitly trusted setting or verified discovery origin."""
    origin = _origin_key(base)
    if origin is None:
        return False
    return origin in _trusted_hook_origins(environ)


def _hook_trust_kind(home: Path) -> str | None:
    """How Codex trusts the plugin hooks, from the managed block enable wrote or hand-granted entries:
    "content" (Codex >= 0.166, a changed file untrusts the hooks), "legacy" (one hash: changed files
    stay trusted), or None."""
    try:
        raw = _read_bounded(home / "config.toml", MAX_CONFIG_BYTES, missing_ok=True)
        raw_text = raw.decode("utf-8") if raw is not None else ""
        _rest, block = _split_hooks_block(raw_text) if raw is not None else ("", None)
    except (ControllerError, OSError, UnicodeDecodeError):
        return None
    if block is not None:
        if "trusted_content_hash" in block:
            return "content"
        return "legacy" if "trusted_hash" in block else None
    if not raw_text:
        return None
    try:
        trusted = _trusted_hooks(_parse_config(raw_text))
    except ControllerError:
        return None
    mw_entries = [
        entry
        for key, entry in trusted.items()
        if isinstance(entry, dict) and key.startswith(f"{HOOKS_PLUGIN_ID}:")
    ]
    if not mw_entries:
        return None
    if any(isinstance(entry.get("trusted_content_hash"), str) and entry.get("trusted_content_hash") for entry in mw_entries):
        return "content"
    if any(isinstance(entry.get("trusted_hash"), str) and entry.get("trusted_hash") for entry in mw_entries):
        return "legacy"
    return None


def hook_watch_facts(plugin_root: Path, home: Path | None) -> dict[str, Any]:
    """Local facts only, bounded (B0/B1m): the plugin root's files and the hooks state the hook reads."""
    facts: dict[str, Any] = {
        "root_present": plugin_root.is_dir(),
        "files": None,
        "version": None,
        "state": "no_home" if home is None else "missing",
        "mode": None,
        "fail_open": None,
        "base_url": None,
        "recorded_digest": None,
        "recorded_version": None,
        "timeout_seconds": None,
        "trusted_hooks": None,
        "trust_kind": None,
    }
    try:
        facts["files"] = _plugin_files(plugin_root)
        facts["version"] = _installed_plugin_version(plugin_root)
    except (ControllerError, OSError):
        pass
    if home is None:
        return facts
    try:
        raw = _owned_file_bytes(home / "modelwarden" / HOOKS_STATE_NAME, HOOK_MAX_STATE_BYTES, private=False)
    except (ControllerError, OSError):
        facts["state"] = "refused"  # the hook refuses it too; never trusted, never fetched from
        return facts
    if raw is None:
        return facts
    try:
        value = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        value = None
    if not isinstance(value, dict) or value.get("schema_version") != HOOKS_SCHEMA_VERSION or value.get("mode") not in HOOKS_MODES:
        facts["state"] = "invalid"
        return facts
    digest = value.get("hooks_digest")
    raw_timeout = value.get("timeout_seconds")
    timeout_seconds = (
        raw_timeout
        if not isinstance(raw_timeout, bool) and isinstance(raw_timeout, int) and raw_timeout > 0
        else None
    )
    raw_trusted = value.get("trusted_hooks")
    trusted_hooks = (
        sorted(raw_trusted)
        if isinstance(raw_trusted, list) and all(isinstance(item, str) for item in raw_trusted)
        else None
    )
    facts.update(
        state="ok",
        mode=value["mode"],
        fail_open=value.get("fail_open") is True,
        base_url=_hook_base_url(value.get("base_url")),
        recorded_digest=digest if isinstance(digest, str) and SHA256_HEX_RE.match(digest) else None,
        recorded_version=_shown_version(value.get("plugin_version")),
        timeout_seconds=timeout_seconds,
        trusted_hooks=trusted_hooks,
        trust_kind=_hook_trust_kind(home),
    )
    return facts


def hook_watch_on(facts: Mapping[str, Any]) -> bool:
    return facts.get("state") == "ok" and facts.get("mode") in ("hooks", "both")


def hook_watch_start(facts: Mapping[str, Any], served: Mapping[str, Any] | None) -> tuple[str, str | None]:
    """B0 + B0s, the verdict at session start: (state, session line). ``served`` is A1's table, or None
    when it couldn't be read. States: inactive (hooks mode off), current, unconfirmed (amber)."""
    def amber(code: str, reason: str) -> tuple[str, str | None]:
        return "unconfirmed", HookLine(HOOK_LINE_UNCONFIRMED.format(reason=reason), code)

    if facts.get("state") == "refused":
        return amber(
            "state_refused",
            "the hooks-mode state file is a link, belongs to another user or others can change it, so it isn't trusted",
        )
    if not hook_watch_on(facts):
        return "inactive", None
    if _hooks_launcher_unproven():
        # Matching files on Windows do not prove a hook launcher actually executes, so keep status amber.
        return amber("hooks_launcher_unproven", HOOKS_LAUNCHER_UNPROVEN_REASON)
    files = facts.get("files")
    if files is None:
        return amber("files_unreadable", "its plugin files can't be read")
    if facts.get("recorded_digest") is None:
        return amber(
            "older_enable",
            "hooks mode was enabled by an older plugin that recorded nothing to check; enable it again to record it",
        )
    if facts["recorded_digest"] != _plugin_files_digest(files):
        return amber(
            "files_changed_since_enable",
            "the plugin's files changed since hooks mode was enabled, so Codex may be skipping its hooks",
        )
    if served is None:
        return amber("proxy_unchecked", "the plugin couldn't be checked against the ModelWarden proxy")
    if served.get("files") != files:
        if served.get("plugin_version") != facts.get("version"):
            return amber(
                "version_skew",
                f"the proxy serves plugin {served.get('plugin_version')} but {facts.get('version') or 'another version'} is installed",
            )
        return amber("package_differs", "the installed plugin differs from the package the proxy serves now")
    if facts.get("trust_kind") not in ("content", "legacy"):
        return amber(
            "trust_unknown",
            "Codex's hook trust entry in config.toml could not be confirmed",
        )
    return "current", None


def _changed_line(start: Mapping[str, Any], reason: str, code: str) -> str:
    kind = start.get("trust_kind")
    template = HOOK_LINE_OFF if kind == "content" else HOOK_LINE_CHANGED_LEGACY if kind == "legacy" else HOOK_LINE_CHANGED_UNKNOWN
    return HookLine(template.format(reason=reason), code)


def hook_watch_change(start: Mapping[str, Any], now: Mapping[str, Any]) -> tuple[str, str | None] | None:
    """B1m: (state, line) for a change during the session that can turn this session's hook checks off or
    weaken them, ("inactive", None) when hooks mode was turned off on purpose, else None. Red states
    ("off", "fail_open") come only from here. The line for changed files follows the trust kind."""
    if not hook_watch_on(start):
        return None
    if not now.get("root_present"):
        return "off", _changed_line(start, "the plugin folder this session runs from was removed", "root_removed")
    if now.get("files") != start.get("files"):
        return "off", _changed_line(start, "the plugin's files changed during this session", "files_changed")
    if now.get("state") != "ok":
        return "off", HookLine(
            HOOK_LINE_OFF.format(reason="the hooks-mode state file was deleted, damaged or made changeable by others"),
            "state_damaged",
        )
    if now.get("mode") not in ("hooks", "both"):
        return "inactive", None
    if now.get("fail_open") and not start.get("fail_open"):
        return "fail_open", HookLine(HOOK_LINE_FAIL_OPEN, "fail_open_on")
    for field, reason in (
        ("base_url", "the hooks-mode proxy address changed during this session"),
        ("mode", "the hooks-mode setting changed during this session"),
        ("recorded_digest", "the recorded hooks digest changed during this session"),
        ("recorded_version", "the recorded plugin version changed during this session"),
        ("trust_kind", "the Codex hook trust format changed during this session"),
        ("timeout_seconds", "the hooks-mode timeout changed during this session"),
        ("trusted_hooks", "the trusted hook list changed during this session"),
    ):
        if now.get(field) != start.get(field):
            return "off", HookLine(HOOK_LINE_OFF.format(reason=reason), "state_changed")
    return None


def hook_watch_served(facts: Mapping[str, Any], home: Path | None) -> dict[str, Any] | None:
    """B0s: A1's table from the proxy the hook uses (the state's base_url), 2 s; None when it can't be read."""
    base = facts.get("base_url")
    if not hook_watch_on(facts) or not isinstance(base, str) or home is None:
        return None
    checked = _hook_base_url(base)
    if checked is None:
        return None
    try:
        key = _hooks_client_key(_paths(home)) if _base_url_pinned_for_key(checked) else None
        return _served_plugin_digest(checked, key, HOOK_WATCH_SERVED_TIMEOUT_SECONDS)
    except (ControllerError, OSError, ValueError):
        return None


# B3 (plan "B3 wire contract v1"): the watch reports its state to the proxy the hook uses. Report-only:
# a refused or failed report changes nothing in the session, and nothing is retried in a loop.
CLIENT_STATUS_PATH = "/v1/hooks/client-status"
HOOK_REPORT_HEARTBEAT_CHECKS = 5  # every 5th 60 s check: a heartbeat every 5 minutes
HOOK_REPORT_STOP_STATUSES = (401, 403, 404)  # a refused key, reports disabled, an older proxy
_REPORT_VERSION_RE = re.compile(r"^[A-Za-z0-9.+-]{1,40}$")
_REPORT_HOST_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")


def _home_tag(home: Path | None) -> str:
    """The first 16 hex of the sha256 of a home's absolute path: shorter, not private."""
    text = str(home.absolute()) if home is not None else ""
    return hashlib.sha256(text.encode("utf-8", "surrogateescape")).hexdigest()[:16]


def hook_report_body(
    kind: str,
    identity: Mapping[str, str],
    state: str,
    line: str | None,
    start: Mapping[str, Any],
    now: Mapping[str, Any],
    home: Path | None,
) -> dict[str, Any]:
    """One report, every field shaped as the endpoint checks it. Values the latest facts lack (the state
    file unreadable mid-session) come from the session's start, which was in hooks mode."""
    now_ok = now.get("state") == "ok"
    version = now.get("version") or start.get("version") or "unknown"
    now_mode = now.get("mode")
    mode = now_mode if now_ok and (state == "inactive" or now_mode in ("hooks", "both")) else start.get("mode")
    trust = now.get("trust_kind") if now_ok else start.get("trust_kind")
    body: dict[str, Any] = {
        "v": 1,
        "client": "codex",
        "kind": kind,
        "instance": identity["instance"],
        "secret": identity["secret"],
        "state": state if state in ("current", "unconfirmed", "off", "fail_open", "inactive") else "unconfirmed",
        "reason": hook_line_reason(line),
        "plugin_version": version if _REPORT_VERSION_RE.match(str(version)) else "unknown",
        "mode": mode if (mode in ("hooks", "both") or (state == "inactive" and mode == "proxy")) else "hooks",
        "trust_kind": trust if trust in ("content", "legacy") else "unknown",
        "fail_open": bool(now.get("fail_open") if now_ok else start.get("fail_open")),
        "state_file": now.get("state") if now.get("state") in ("ok", "missing", "invalid", "refused") else "missing",
        "home": _home_tag(home),
        "resolved_home": _home_tag(_paths().codex_home),
    }
    if home is not None and _send_host_identity(_paths(home)):
        host = _machine_host()
        if host is not None and _REPORT_HOST_RE.match(host):
            body["host"] = host
    return body


def hook_report_send(base: str, home: Path | None, body: Mapping[str, Any], timeout: float) -> int | None:
    """POST one report to the hook's checked base_url with the key read under the hook's rules; the
    HTTP status, or None when it couldn't be sent. Never raises, never retries."""
    try:
        checked = _hook_base_url(base)
        if checked is None:
            return None
        target = urlsplit(checked)
        if target.scheme not in ("http", "https") or not target.hostname:
            return None
        if target.scheme == "http" and not _is_loopback_host(target.hostname):
            return None
        key = _hooks_client_key(_paths(home)) if (home is not None and _base_url_pinned_for_key(checked)) else None
        port = target.port or (443 if target.scheme == "https" else 80)
        payload = json.dumps(body, ensure_ascii=True, separators=(",", ":")).encode("ascii")
        headers = {"Content-Type": "application/json", "Accept": "application/json", "Connection": "close"}
        if key is not None:
            headers["Authorization"] = f"Bearer {key}"
        if target.scheme == "https":
            ctx = _hooks_ssl_context(home=home)
            connection: http.client.HTTPConnection = http.client.HTTPSConnection(
                target.hostname, port, timeout=timeout, context=ctx
            )
        else:
            connection = http.client.HTTPConnection(target.hostname, port, timeout=timeout)
        try:
            connection.request("POST", target.path.rstrip("/") + CLIENT_STATUS_PATH, body=payload, headers=headers)
            response = connection.getresponse()
            response.read(4096)
            return response.status
        finally:
            connection.close()
    except (ControllerError, OSError, ValueError, http.client.HTTPException):
        return None


def _hooks_status(paths: Paths, *, codex_bin: str | None, timeout: float) -> dict[str, Any]:
    state = _read_hooks_state(paths)
    _raw, text, _parsed = _read_config(paths, paths.root_config)
    _stripped, block = _split_hooks_block(text)
    result: dict[str, Any] = {
        "ok": True,
        "action": "hooks_mode",
        "mode": state.get("mode") if state else "proxy",
        "hooks_enabled": False,
        "state_present": state is not None,
        "trust_block_present": block is not None,
        "client_key_stored": _regular_file(_hooks_key_path(paths), missing_ok=True) is not None,
        "fail_open": bool(state and state.get("fail_open") is True),
    }
    if state is None:
        return result
    if block is not None:
        result["trust_source"] = "managed"
    if _hooks_launcher_unproven():
        # Plan I5/R3: a Windows home is never reported guarded from its files
        # (trust written elsewhere, e.g. from WSL), and no Codex is started.
        result["launcher"] = "unproven"
        result["trust_check"] = "unavailable: hooks_launcher_unproven"
        return result
    try:
        binary = _find_codex_binary(codex_bin)
        current = {
            key: _hook_trust_fields(digest)
            for key, digest in _plugin_hook_entries(_hooks_list_runner(binary, paths.codex_home, os.getcwd(), timeout))
        }
    except ControllerError as failure:
        result["trust_check"] = f"unavailable: {failure.code}"
        return result
    trusted = _trusted_hooks(_parse_config(text))
    stale = sorted(
        key
        for key, fields in current.items()
        if not _hook_trust_current(trusted.get(key), fields)
    )
    result["trust_check"] = "current" if not stale else "stale"
    result["stale_hooks"] = len(stale)
    # Hooks are enabled only while Codex lists every plugin hook and the config
    # grants all trust fields those current hashes require. Managed block
    # presence alone is not evidence of enforcement; hand-granted trust counts
    # as config trust when it is current.
    if not stale and state.get("mode") in ("hooks", "both"):
        result["hooks_enabled"] = True
        if block is None:
            result["trust_source"] = "config"
    return result


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--codex-home", help="Codex state directory (default: CODEX_HOME or ~/.codex)")
    parser.add_argument("--base-url", default=os.environ.get("MODELWARDEN_BASE_URL", DEFAULT_BASE_URL))
    parser.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT_SECONDS)
    commands = parser.add_subparsers(dest="command", required=True)
    setup_parser = commands.add_parser("setup")
    setup_parser.add_argument("--model", required=True)
    setup_parser.add_argument("--effort", required=True)
    setup_parser.add_argument(
        "--disable-auth",
        action="store_true",
        help="remove managed provider authentication and fetch the catalog without a client credential",
    )
    setup_parser.add_argument(
        "--refresh-interval-seconds",
        type=int,
        default=DEFAULT_REFRESH_INTERVAL_SECONDS,
    )
    select_parser = commands.add_parser("select")
    select_parser.add_argument("--model", required=True)
    select_parser.add_argument("--effort", required=True)
    refresh_parser = commands.add_parser("refresh")
    refresh_parser.add_argument("--force", action="store_true")
    commands.add_parser("activate", help="atomically activate the ModelWarden profile in desktop/root Codex config")
    commands.add_parser("deactivate", help="restore the native/root Codex config captured at activation")
    commands.add_parser("status")
    commands.add_parser("uninstall")
    hooks_parser = commands.add_parser(
        "hooks-mode",
        help="proxy | hooks | both: protect Codex tool calls through the plugin's hooks (trusts the plugin hooks in config.toml)",
    )
    hooks_parser.add_argument("--mode", required=True, choices=[*HOOKS_MODES, "status"])
    hooks_parser.add_argument("--codex-bin", help="absolute path of the codex executable (default: PATH)")
    hooks_parser.add_argument("--fail-open", action="store_true", help="let calls run when ModelWarden cannot be reached (default: block)")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        if args.command == "setup":
            result = setup(
                model=args.model,
                effort=args.effort,
                base_url=args.base_url,
                refresh_interval_seconds=args.refresh_interval_seconds,
                codex_home=args.codex_home,
                timeout=args.timeout,
                disable_auth=args.disable_auth,
            )
        elif args.command == "select":
            result = select(
                model=args.model,
                effort=args.effort,
                codex_home=args.codex_home,
                timeout=args.timeout,
            )
        elif args.command == "refresh":
            result = refresh(force=args.force, codex_home=args.codex_home, timeout=args.timeout)
        elif args.command == "activate":
            result = activate(codex_home=args.codex_home)
        elif args.command == "deactivate":
            result = deactivate(codex_home=args.codex_home)
        elif args.command == "status":
            result = status(codex_home=args.codex_home)
        elif args.command == "hooks-mode":
            result = hooks_mode(
                mode=args.mode,
                base_url=args.base_url,
                codex_bin=args.codex_bin,
                fail_open=args.fail_open,
                codex_home=args.codex_home,
            )
        else:
            result = uninstall(codex_home=args.codex_home)
    except ControllerError as exc:
        print(json.dumps({"ok": False, "error": {"code": exc.code, "message": exc.message}}, separators=(",", ":")), file=sys.stderr)
        return 2
    print(json.dumps(result, ensure_ascii=True, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
