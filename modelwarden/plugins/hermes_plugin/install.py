#!/usr/bin/env python3
"""Non-destructive installer for the ModelWarden Hermes Agent plugin.

Installs into `~/.hermes/plugins/modelwarden/` (or `$HERMES_HOME/plugins/modelwarden/`)
and non-destructively adds `modelwarden` to `plugins.enabled` in `config.yaml`,
preserving all existing `~/.hermes/config.yaml` entries, `cli-config.yaml`,
`memhole`, and every other installed plugin or shell hook.

Usage:
  python3 install.py [--hermes-home PATH]
  python3 install.py --check [--hermes-home PATH]
  python3 install.py --uninstall [--hermes-home PATH]
"""

from __future__ import annotations

import argparse
import os
import re
import shutil
import sys
import tempfile
from pathlib import Path
from typing import Any

try:
    import yaml
except ImportError:  # pragma: no cover - optional dependency
    yaml = None  # type: ignore[assignment]

PLUGIN_NAME = "modelwarden"
PLUGIN_FILES = (
    "plugin.yaml",
    "__init__.py",
    "modelwarden_hermes.py",
    "README.md",
)
MODEL_PROVIDER_FILES = (
    "plugin.yaml",
    "__init__.py",
)
EXECUTABLE_FILES = frozenset({"modelwarden_hermes.py"})


def resolve_hermes_home(explicit: str | None = None) -> Path:
    if explicit:
        return Path(explicit).expanduser().resolve()
    env_home = (os.environ.get("HERMES_HOME") or "").strip()
    if env_home:
        return Path(env_home).expanduser().resolve()
    return (Path.home() / ".hermes").resolve()


def _source_dir() -> Path:
    return Path(__file__).resolve().parent


def _atomic_write_text(path: Path, text: str, mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    try:
        if sys.platform != "win32":
            os.fchmod(fd, mode)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
        os.replace(tmp_name, path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _yaml_list_items(raw_block: list[str], key: str) -> tuple[int | None, int | None, list[str]]:
    """Find a YAML block list under `plugins:` for `key` (2-space or 4-space indented)."""
    key_re = re.compile(rf"^(\s+){re.escape(key)}\s*:\s*(.*)\Z")
    for idx, line in enumerate(raw_block):
        match = key_re.match(line.rstrip("\r\n"))
        if not match:
            continue
        indent = len(match.group(1))
        inline = match.group(2).strip()
        if inline.startswith("[") and inline.endswith("]"):
            inner = inline[1:-1].strip()
            items = [
                tok.strip().strip("'\"")
                for tok in inner.split(",")
                if tok.strip().strip("'\"")
            ]
            return idx, idx + 1, items
        end = idx + 1
        items: list[str] = []
        while end < len(raw_block):
            cur = raw_block[end]
            stripped = cur.strip()
            if not stripped or stripped.startswith("#"):
                end += 1
                continue
            cur_indent = len(cur) - len(cur.lstrip(" "))
            if cur_indent <= indent and not stripped.startswith("-"):
                break
            item_match = re.match(r"^\s*-\s+(.+?)\s*(?:#.*)?\Z", cur.rstrip("\r\n"))
            if item_match:
                items.append(item_match.group(1).strip().strip("'\""))
                end += 1
            elif cur_indent > indent:
                end += 1
            else:
                break
        return idx, end, items
    return None, None, []


def _format_yaml_list(indent: str, key: str, items: list[str]) -> list[str]:
    if not items:
        return [f"{indent}{key}: []\n"]
    lines = [f"{indent}{key}:\n"]
    for item in items:
        lines.append(f"{indent}  - {item}\n")
    return lines


def _update_config_yaml_text(existing_text: str, *, enable: bool) -> str:
    """Non-destructively add or remove `modelwarden` in `plugins.enabled` (and clear from `disabled`).

    Preserves all unrelated YAML sections, comments, `mcp_servers`, `hooks`,
    and other enabled plugins (e.g. `memhole`).
    """
    if not existing_text.strip():
        if not enable:
            return existing_text
        return f"plugins:\n  enabled:\n    - {PLUGIN_NAME}\n"

    lines = existing_text.splitlines(keepends=True)
    if lines and not lines[-1].endswith("\n"):
        lines[-1] += "\n"

    # Locate top-level `plugins:` block.
    plugins_start: int | None = None
    plugins_end: int = len(lines)
    for idx, line in enumerate(lines):
        if re.match(r"^plugins\s*:\s*(?:#.*)?$", line.rstrip("\r\n")):
            plugins_start = idx
            break
        if re.match(r"^plugins\s*:\s*\{\s*\}\s*(?:#.*)?$", line.rstrip("\r\n")):
            plugins_start = idx
            lines[idx] = "plugins:\n"
            break

    if plugins_start is None:
        if not enable:
            return existing_text
        sep = "" if (not lines or lines[-1].strip() == "") else "\n"
        result = "".join(lines) + f"{sep}plugins:\n  enabled:\n    - {PLUGIN_NAME}\n"
        _validate_yaml_if_available(result)
        return result

    for idx in range(plugins_start + 1, len(lines)):
        line = lines[idx]
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if not line[0].isspace():
            plugins_end = idx
            break

    block = list(lines[plugins_start + 1 : plugins_end])
    indent = "  "
    for line in block:
        stripped = line.strip()
        if stripped and not stripped.startswith("#"):
            leading = len(line) - len(line.lstrip(" "))
            if leading > 0:
                indent = " " * leading
                break

    # Update `enabled` list inside `plugins:` block.
    en_start, en_end, en_items = _yaml_list_items(block, "enabled")
    if enable:
        if PLUGIN_NAME not in en_items:
            en_items.append(PLUGIN_NAME)
    else:
        en_items = [item for item in en_items if item != PLUGIN_NAME]

    if en_start is not None and en_end is not None:
        block[en_start:en_end] = _format_yaml_list(indent, "enabled", en_items)
    elif enable:
        block.extend(_format_yaml_list(indent, "enabled", en_items))

    # If enabling, also remove `modelwarden` from `plugins.disabled` if present.
    if enable:
        dis_start, dis_end, dis_items = _yaml_list_items(block, "disabled")
        if dis_start is not None and dis_end is not None and PLUGIN_NAME in dis_items:
            dis_items = [item for item in dis_items if item != PLUGIN_NAME]
            block[dis_start:dis_end] = _format_yaml_list(indent, "disabled", dis_items)

    result = "".join(lines[: plugins_start + 1] + block + lines[plugins_end:])
    _validate_yaml_if_available(result)
    return result


def _validate_yaml_if_available(text: str) -> None:
    if yaml is None:
        return
    parsed = yaml.safe_load(text)
    if parsed is not None and not isinstance(parsed, dict):
        raise ValueError("config.yaml root must be a YAML mapping")


def _config_has_plugin_enabled(config_path: Path) -> tuple[bool, bool]:
    """Return `(is_enabled, is_disabled)` from `config.yaml`."""
    if not config_path.is_file():
        return False, False
    text = config_path.read_text(encoding="utf-8")
    if yaml is not None:
        try:
            data: Any = yaml.safe_load(text) or {}
            if isinstance(data, dict):
                plugins = data.get("plugins")
                if isinstance(plugins, dict):
                    enabled = plugins.get("enabled")
                    disabled = plugins.get("disabled")
                    is_en = isinstance(enabled, list) and PLUGIN_NAME in enabled
                    is_dis = isinstance(disabled, list) and PLUGIN_NAME in disabled
                    return is_en, is_dis
        except Exception:
            pass
    # Fallback line parser if PyYAML is not installed.
    lines = text.splitlines(keepends=True)
    plugins_start = next(
        (i for i, l in enumerate(lines) if re.match(r"^plugins\s*:", l)),
        None,
    )
    if plugins_start is None:
        return False, False
    plugins_end = len(lines)
    for i in range(plugins_start + 1, len(lines)):
        if lines[i].strip() and not lines[i].startswith("#") and not lines[i][0].isspace():
            plugins_end = i
            break
    block = lines[plugins_start + 1 : plugins_end]
    _, _, en_items = _yaml_list_items(block, "enabled")
    _, _, dis_items = _yaml_list_items(block, "disabled")
    return PLUGIN_NAME in en_items, PLUGIN_NAME in dis_items


def install_plugin(hermes_home: Path) -> int:
    src = _source_dir()
    dest = hermes_home / "plugins" / PLUGIN_NAME
    dest.mkdir(parents=True, exist_ok=True)

    for rel in PLUGIN_FILES:
        src_file = src / rel
        if not src_file.is_file():
            print(f"ERROR: missing source file {src_file}", file=sys.stderr)
            return 1
        dst_file = dest / rel
        content = src_file.read_bytes()
        fd, tmp_name = tempfile.mkstemp(prefix=f".{rel}.", suffix=".tmp", dir=str(dest))
        try:
            mode = 0o755 if rel in EXECUTABLE_FILES else 0o644
            if sys.platform != "win32":
                os.fchmod(fd, mode)
            with os.fdopen(fd, "wb") as fh:
                fh.write(content)
            os.replace(tmp_name, dst_file)
        except Exception:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
            raise

    provider_src = src / "model_provider"
    provider_dest = hermes_home / "plugins" / "model-providers" / PLUGIN_NAME
    if provider_src.is_dir():
        provider_dest.mkdir(parents=True, exist_ok=True)
        for rel in MODEL_PROVIDER_FILES:
            src_file = provider_src / rel
            if not src_file.is_file():
                print(f"ERROR: missing model-provider file {src_file}", file=sys.stderr)
                return 1
            dst_file = provider_dest / rel
            content = src_file.read_bytes()
            fd, tmp_name = tempfile.mkstemp(prefix=f".{rel}.", suffix=".tmp", dir=str(provider_dest))
            try:
                if sys.platform != "win32":
                    os.fchmod(fd, 0o644)
                with os.fdopen(fd, "wb") as fh:
                    fh.write(content)
                os.replace(tmp_name, dst_file)
            except Exception:
                try:
                    os.unlink(tmp_name)
                except OSError:
                    pass
                raise

    config_path = hermes_home / "config.yaml"
    existing_text = config_path.read_text(encoding="utf-8") if config_path.is_file() else ""
    existing_mode = (config_path.stat().st_mode & 0o777) if config_path.is_file() else 0o600
    updated_text = _update_config_yaml_text(existing_text, enable=True)
    if updated_text != existing_text or not config_path.exists():
        _atomic_write_text(config_path, updated_text, mode=existing_mode)

    print(f"Installed ModelWarden Hermes plugin to {dest}")
    if provider_src.is_dir():
        print(f"Installed ModelWarden Hermes model-provider profile to {provider_dest}")
    print(f"Enabled '{PLUGIN_NAME}' in {config_path} (existing config, cli-config.yaml, and other plugins preserved)")
    return 0


def check_plugin(hermes_home: Path) -> int:
    dest = hermes_home / "plugins" / PLUGIN_NAME
    problems: list[str] = []
    if not dest.is_dir():
        problems.append(f"plugin directory missing: {dest}")
    else:
        for rel in PLUGIN_FILES:
            p = dest / rel
            if not p.is_file():
                problems.append(f"missing plugin file: {p}")

    if (_source_dir() / "model_provider").is_dir():
        provider_dest = hermes_home / "plugins" / "model-providers" / PLUGIN_NAME
        if not provider_dest.is_dir():
            problems.append(f"model-provider directory missing: {provider_dest}")
        else:
            for rel in MODEL_PROVIDER_FILES:
                p = provider_dest / rel
                if not p.is_file():
                    problems.append(f"missing model-provider file: {p}")

    config_path = hermes_home / "config.yaml"
    is_enabled, is_disabled = _config_has_plugin_enabled(config_path)
    if is_disabled:
        problems.append(f"'{PLUGIN_NAME}' is listed in plugins.disabled in {config_path}")
    if not is_enabled:
        problems.append(f"'{PLUGIN_NAME}' is not listed in plugins.enabled in {config_path}")

    if problems:
        for item in problems:
            print(f"FAIL: {item}", file=sys.stderr)
        return 1

    print(f"OK: ModelWarden Hermes plugin installed at {dest} and enabled in {config_path}")
    return 0


def uninstall_plugin(hermes_home: Path) -> int:
    dest = hermes_home / "plugins" / PLUGIN_NAME
    if dest.exists():
        shutil.rmtree(dest)

    provider_dest = hermes_home / "plugins" / "model-providers" / PLUGIN_NAME
    if provider_dest.exists():
        shutil.rmtree(provider_dest)

    config_path = hermes_home / "config.yaml"
    if config_path.is_file():
        existing_text = config_path.read_text(encoding="utf-8")
        existing_mode = config_path.stat().st_mode & 0o777
        updated_text = _update_config_yaml_text(existing_text, enable=False)
        if updated_text != existing_text:
            _atomic_write_text(config_path, updated_text, mode=existing_mode)

    print(f"Uninstalled ModelWarden Hermes plugin from {dest} (other plugins and cli-config.yaml preserved)")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Install, verify, or uninstall the ModelWarden Hermes Agent plugin (non-destructive)."
    )
    parser.add_argument(
        "--hermes-home",
        default=None,
        help="Target Hermes home directory (default: $HERMES_HOME or ~/.hermes)",
    )
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--check", action="store_true", help="Verify installation and config status")
    group.add_argument("--uninstall", action="store_true", help="Remove only the ModelWarden plugin and config entry")
    args = parser.parse_args(argv)

    hermes_home = resolve_hermes_home(args.hermes_home)
    if args.check:
        return check_plugin(hermes_home)
    if args.uninstall:
        return uninstall_plugin(hermes_home)
    return install_plugin(hermes_home)


if __name__ == "__main__":
    raise SystemExit(main())
