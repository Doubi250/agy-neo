"""Filesystem paths, Scoop target defaults, and metadata cache helpers for Windows."""

from __future__ import annotations

import json
import os
import pathlib

HOME = pathlib.Path.home()
REPO = pathlib.Path(__file__).resolve().parent.parent

APP_DATA_DIR = HOME / ".gemini" / "antigravity-cli"
CONFIG_DIR = HOME / ".gemini" / "config"
SETTINGS_PATH = APP_DATA_DIR / "settings.json"
AGY_NEO_CONF_SOURCE = REPO / "agy-neo.conf"
AGY_NEO_CONF_TARGET = APP_DATA_DIR / "agy-neo.conf"

SKILLS_SOURCE_DIR = REPO / "skills"
SKILLS_TARGET_DIR = CONFIG_DIR / "skills"

HOOK_SCRIPT_SOURCE = REPO / "hooks" / "audio_read_guard.py"
HOOK_SCRIPT_TARGET = CONFIG_DIR / "scripts" / "audio_read_guard.py"
HOOKS_TARGET_PATH = CONFIG_DIR / "hooks.json"

POWERLINE_LIVE_DIR = HOME / ".agy-powerline"
POWERLINE_REAPPLY_TARGET = POWERLINE_LIVE_DIR / "reapply-patches.js"
POWERLINE_CONF_PATH = POWERLINE_LIVE_DIR / "statusline.config.json"
POWERLINE_PATCH_SOURCE = REPO / "agy_powerline" / "cache_keepalive_patch.js"

SCOOP_ROOT = pathlib.Path(os.environ.get("SCOOP", r"D:\ProgramData\Scoop"))
DEFAULT_BINARIES: tuple[pathlib.Path, ...] = (
    SCOOP_ROOT / "apps" / "agy-neo" / "current" / "antigravity-cli.exe",
    SCOOP_ROOT / "apps" / "antigravity-cli" / "current" / "antigravity-cli.exe",
)

LOCAL_APPDATA = pathlib.Path(os.environ.get("LOCALAPPDATA", str(HOME / "AppData" / "Local")))
CACHE_DIR = LOCAL_APPDATA / "agy-neo-win"
META_CACHE_PATH = CACHE_DIR / "meta-cache.json"


def backup_path_for(binary: pathlib.Path, version: str) -> pathlib.Path:
    """Return the version-pinned `.orig` backup path beside `binary`."""
    suffix = f".v{version}.orig"
    if binary.name.endswith(suffix):
        return binary
    return binary.with_name(f"{binary.name}{suffix}")


def load_meta_cache() -> dict[str, dict]:
    """Load the cached pclntab / symbol offsets keyed by binary size + header digest."""
    try:
        data = json.loads(META_CACHE_PATH.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, json.JSONDecodeError):
        return {}


def save_meta_cache(cache: dict[str, dict]) -> None:
    """Persist the metadata cache atomically."""
    try:
        CACHE_DIR.mkdir(parents=True, exist_ok=True)
        tmp = META_CACHE_PATH.with_suffix(".tmp")
        tmp.write_text(json.dumps(cache, indent=2) + "\n", encoding="utf-8")
        os.replace(tmp, META_CACHE_PATH)
    except OSError:
        pass
