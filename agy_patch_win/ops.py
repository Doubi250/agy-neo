"""Status inspection, apply/revert operations, Windows harness sync, and CLI entrypoint."""

from __future__ import annotations

import argparse
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys

from .paths import (
    AGY_NEO_CONF_SOURCE,
    AGY_NEO_CONF_TARGET,
    DEFAULT_BINARIES,
    HOOKS_TARGET_PATH,
    HOOK_SCRIPT_SOURCE,
    HOOK_SCRIPT_TARGET,
    SETTINGS_PATH,
    SKILLS_SOURCE_DIR,
    SKILLS_TARGET_DIR,
    backup_path_for,
)
from .pe import expand_section_vsize, parse_pe, sha256_file, strip_authenticode_and_checksum
from .registry import GROUP_SPEC_MAP, GROUP_SPECS, resolve_patch_plan, resolve_patch_sites, resolve_site_groups
from .x64 import PatchSite


def resolve_default_binary() -> pathlib.Path:
    for candidate in DEFAULT_BINARIES:
        if candidate.is_file():
            return candidate
    return DEFAULT_BINARIES[0]


def detect_binary_version(binary: pathlib.Path) -> str:
    """Detect the agy version by running `<binary> --version`, falling back to filename tag."""
    try:
        out = subprocess.run(
            [str(binary), "--version"],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        m = re.search(r"\b(\d+\.\d+\.\d+)\b", (out.stdout or "") + "\n" + (out.stderr or ""))
        if m:
            return m.group(1)
    except OSError:
        pass
    m = re.search(r"\.v(\d+\.\d+\.\d+)\.", binary.name)
    if m:
        return m.group(1)
    raise RuntimeError(f"Could not determine agy version from {binary}")


def site_state(data: bytes | bytearray, site: PatchSite) -> str:
    cur = bytes(data[site.offset : site.offset + len(site.patched)])
    if cur == site.patched:
        return "patched"
    if site.original is not None and cur == site.original:
        return "stock"
    return "unknown"


def _sync_harness() -> None:
    """Sync agy-neo.conf, multimodal skills (as real files), and audio-read-guard hook."""
    # 1. agy-neo.conf (install once, preserve user edits)
    if AGY_NEO_CONF_SOURCE.is_file() and not AGY_NEO_CONF_TARGET.exists():
        AGY_NEO_CONF_TARGET.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(AGY_NEO_CONF_SOURCE, AGY_NEO_CONF_TARGET)

    # 2. Skills (copy as real files — never symlinks)
    if SKILLS_SOURCE_DIR.is_dir():
        SKILLS_TARGET_DIR.mkdir(parents=True, exist_ok=True)
        for skill_dir in SKILLS_SOURCE_DIR.iterdir():
            if not skill_dir.is_dir():
                continue
            dst_dir = SKILLS_TARGET_DIR / skill_dir.name
            if dst_dir.is_symlink():
                dst_dir.unlink()
            dst_dir.mkdir(parents=True, exist_ok=True)
            for item in skill_dir.rglob("*"):
                if item.is_file():
                    rel = item.relative_to(skill_dir)
                    dst_file = dst_dir / rel
                    dst_file.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(item, dst_file)

    # 3. PreToolUse audio-read-guard hook
    if HOOK_SCRIPT_SOURCE.is_file():
        HOOK_SCRIPT_TARGET.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(HOOK_SCRIPT_SOURCE, HOOK_SCRIPT_TARGET)

        hooks_obj: dict = {}
        if HOOKS_TARGET_PATH.is_file():
            try:
                loaded = json.loads(HOOKS_TARGET_PATH.read_text(encoding="utf-8"))
                if isinstance(loaded, dict):
                    hooks_obj = loaded
            except json.JSONDecodeError as exc:
                raise RuntimeError(f"Refusing to overwrite invalid JSON in {HOOKS_TARGET_PATH}: {exc}") from exc

        script_pos = HOOK_SCRIPT_TARGET.as_posix()
        hooks_obj["audio-read-guard"] = {
            "enabled": True,
            "PreToolUse": [
                {
                    "matcher": "read_file|view_file",
                    "hooks": [
                        {
                            "type": "command",
                            "command": f'python -X utf8 "{script_pos}"',
                            "timeout": 10,
                        }
                    ],
                }
            ],
        }
        HOOKS_TARGET_PATH.parent.mkdir(parents=True, exist_ok=True)
        tmp = HOOKS_TARGET_PATH.with_suffix(".tmp")
        tmp.write_text(json.dumps(hooks_obj, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        os.replace(tmp, HOOKS_TARGET_PATH)


def set_context_window(value: str) -> None:
    """Update AUTO_COMPACT_WINDOW in `agy-neo.conf`."""
    AGY_NEO_CONF_TARGET.parent.mkdir(parents=True, exist_ok=True)
    if AGY_NEO_CONF_TARGET.is_file():
        text = AGY_NEO_CONF_TARGET.read_text(encoding="utf-8")
    elif AGY_NEO_CONF_SOURCE.is_file():
        text = AGY_NEO_CONF_SOURCE.read_text(encoding="utf-8")
    else:
        text = ""
    line = f"AUTO_COMPACT_WINDOW={value}"
    if re.search(r"^AUTO_COMPACT_WINDOW=.*$", text, flags=re.MULTILINE):
        updated = re.sub(r"^AUTO_COMPACT_WINDOW=.*$", line, text, count=1, flags=re.MULTILINE)
    else:
        updated = text.rstrip("\n") + ("\n" if text else "") + line + "\n"
    AGY_NEO_CONF_TARGET.write_text(updated, encoding="utf-8")
    print(f"Updated {AGY_NEO_CONF_TARGET}: {line}")


def apply_patch(binary: pathlib.Path, sync_harness: bool = True, allow_degraded: bool = False) -> int:
    """Apply configured patch groups from clean `.orig` backup onto `binary`."""
    if not binary.is_file():
        raise RuntimeError(f"Binary not found: {binary}")
    version = detect_binary_version(binary)
    backup = backup_path_for(binary, version)

    if not backup.is_file():
        raw = binary.read_bytes()
        # Validate clean stock binary before saving `.orig`
        resolve_patch_plan(raw, version, strict=True, allow_degraded=allow_degraded)
        tmp_bak = backup.with_suffix(".tmp")
        tmp_bak.write_bytes(raw)
        os.replace(tmp_bak, backup)
        print(f"Created clean backup: {backup}")
    else:
        raw = backup.read_bytes()

    sites, applied_groups, skipped = resolve_patch_plan(
        raw, version, strict=True, allow_degraded=allow_degraded
    )
    buf = bytearray(raw)
    pe = parse_pe(buf)
    text_sec = pe.section(".text")
    text_max_off = text_sec.raw_ptr + text_sec.vsize
    for site in sites:
        buf[site.offset : site.offset + len(site.patched)] = site.patched
        site_end = site.offset + len(site.patched)
        if text_sec.raw_ptr <= site.offset and site_end <= text_sec.raw_ptr + text_sec.raw_size:
            if site_end > text_max_off:
                text_max_off = site_end
    expand_section_vsize(buf, pe, ".text", text_max_off)
    stripped = strip_authenticode_and_checksum(buf, pe)

    tmp_out = binary.with_name(f".{binary.name}.patched.tmp")
    tmp_out.write_bytes(buf)
    os.replace(tmp_out, binary)

    if sync_harness:
        _sync_harness()

    sig_note = " (stripped Authenticode)" if stripped else ""
    if skipped:
        print(f"WARNING: Degraded mode skipped {len(skipped)} cosmetic group(s):", file=sys.stderr)
        for name, reason in skipped.items():
            print(f"  - {name}: {reason}", file=sys.stderr)
        print(
            f"Patched {binary} (v{version}): {len(sites)} sites across "
            f"{len(applied_groups)}/{len(GROUP_SPECS)} groups (degraded; skipped {len(skipped)} cosmetic){sig_note}"
        )
    else:
        print(f"Patched {binary} (v{version}): {len(sites)} sites across {len(GROUP_SPECS)} groups{sig_note}")
    return 0


def revert_patch(binary: pathlib.Path) -> int:
    """Restore `binary` from its `.orig` backup."""
    version = detect_binary_version(binary)
    backup = backup_path_for(binary, version)
    if not backup.is_file():
        raise RuntimeError(f"Backup not found: {backup}")
    tmp_out = binary.with_name(f".{binary.name}.revert.tmp")
    shutil.copy2(backup, tmp_out)
    os.replace(tmp_out, binary)
    print(f"Reverted {binary} from {backup} (sha256={sha256_file(binary)})")
    return 0


def print_status(binary: pathlib.Path, verbose: bool = False) -> int:
    """Inspect patch state across all groups."""
    if not binary.is_file():
        print(f"Binary not found: {binary}", file=sys.stderr)
        return 2
    version = detect_binary_version(binary)
    backup = backup_path_for(binary, version)
    data = binary.read_bytes()
    groups = resolve_site_groups(data, version, strict=False)

    total = 0
    patched_cnt = 0
    stock_cnt = 0
    unknown_cnt = 0
    errors: list[str] = []

    print(f"Binary : {binary} (v{version}, {len(data):,} bytes)")
    print(f"Backup : {backup} ({'present' if backup.is_file() else 'missing'})")

    for name, res in groups.items():
        tier = GROUP_SPEC_MAP[name].tier if name in GROUP_SPEC_MAP else "core"
        if isinstance(res, Exception):
            errors.append(f"{name} [{tier}]: {res}")
            if verbose:
                print(f"  [ERR] {name} [{tier}]: {res}")
            continue
        states = [site_state(data, s) for s in res]
        total += len(states)
        p = sum(1 for x in states if x == "patched")
        st = sum(1 for x in states if x == "stock")
        u = sum(1 for x in states if x == "unknown")
        patched_cnt += p
        stock_cnt += st
        unknown_cnt += u
        if verbose:
            tag = "OK" if p == len(states) else ("STOCK" if st == len(states) else "MIXED")
            print(f"  [{tag:5s}] {name:18s} [{tier:8s}] {p}/{len(states)} patched")
            for s, st_lbl in zip(res, states):
                print(f"           - [{st_lbl:7s}] {s.name} @ {hex(s.va)} ({len(s.patched)}B)")

    if errors:
        print(f"Errors ({len(errors)} groups):")
        for e in errors:
            print(f"  ! {e}")
        return 1

    if patched_cnt == total and total > 0:
        summary = "patched"
    elif stock_cnt == total and total > 0:
        summary = "stock"
    else:
        summary = "mixed"
    print(f"Status : {summary} ({patched_cnt}/{total} sites across {len(GROUP_SPECS)} groups; stock={stock_cnt}, unknown={unknown_cnt})")
    return 0


def main(description: str | None = None) -> int:
    ap = argparse.ArgumentParser(description=description or "Windows x86-64 patcher for Google Antigravity CLI (agy).")
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument("--status", action="store_true", help="Inspect current patch state")
    mode.add_argument("--apply", action="store_true", help="Apply all patch groups from clean backup")
    mode.add_argument("--revert", action="store_true", help="Restore stock binary from backup")
    ap.add_argument("--binary", type=pathlib.Path, default=None, help="Target antigravity-cli.exe path")
    ap.add_argument("--set-window", metavar="SPEC", help="Set AUTO_COMPACT_WINDOW in agy-neo.conf (e.g. 512K, 800K, 80%%)")
    ap.add_argument("--no-sync", action="store_true", help="Skip syncing skills, hook, and agy-neo.conf on --apply")
    ap.add_argument(
        "--allow-degraded",
        action="store_true",
        help="Apply core groups even if cosmetic TUI groups fail to resolve",
    )
    ap.add_argument("-v", "--verbose", action="store_true", help="Print per-group and per-site status")
    args = ap.parse_args()

    if args.set_window:
        set_context_window(args.set_window)
        if not (args.status or args.apply or args.revert):
            return 0

    binary = args.binary or resolve_default_binary()
    if args.apply:
        return apply_patch(binary, sync_harness=not args.no_sync, allow_degraded=args.allow_degraded)
    if args.revert:
        return revert_patch(binary)
    return print_status(binary, verbose=args.verbose)
