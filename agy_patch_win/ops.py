"""Status inspection, apply/revert operations, Windows harness sync, and CLI entrypoint."""

from __future__ import annotations

import argparse
import contextlib
import ctypes
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import time
import uuid
from typing import Iterator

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


def _is_pid_alive(pid: int) -> bool:
    """Return True if process `pid` is currently alive."""
    if pid <= 0:
        return False
    if os.name == "nt":
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        handle = kernel32.OpenProcess(0x1000, False, pid)
        if not handle:
            return ctypes.get_last_error() == 5
        try:
            code = ctypes.c_uint32(0)
            ok = kernel32.GetExitCodeProcess(handle, ctypes.byref(code))
            return bool(ok and code.value == 259)
        finally:
            kernel32.CloseHandle(handle)
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False


@contextlib.contextmanager
def _binary_lock(binary: pathlib.Path, timeout: float = 10.0) -> Iterator[None]:
    """Acquire an exclusive inter-process PID lock alongside `binary`."""
    lock_path = binary.with_name(f".{binary.name}.patch.lock")
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    deadline = time.monotonic() + timeout
    while True:
        try:
            fd = os.open(str(lock_path), os.O_CREAT | os.O_EXCL | os.O_WRONLY)
            try:
                os.write(fd, f"{os.getpid()}\n{time.time()}\n".encode("ascii"))
            finally:
                os.close(fd)
            break
        except FileExistsError:
            try:
                first_line = lock_path.read_text(encoding="utf-8", errors="replace").splitlines()[0].strip()
                holder_pid = int(first_line)
            except Exception:
                holder_pid = -1
            if holder_pid > 0 and _is_pid_alive(holder_pid):
                if time.monotonic() >= deadline:
                    raise RuntimeError(f"Another patch/revert process (PID {holder_pid}) holds lock {lock_path}")
                time.sleep(0.05)
                continue
            try:
                lock_path.unlink(missing_ok=True)
            except OSError:
                pass
            if time.monotonic() >= deadline:
                raise RuntimeError(f"Timed out waiting for stale lock {lock_path}")
            time.sleep(0.01)
    try:
        yield
    finally:
        lock_path.unlink(missing_ok=True)


def _unique_tmp(target: pathlib.Path, tag: str) -> pathlib.Path:
    """Return a process-unique temporary path alongside `target`."""
    return target.with_name(f".{target.name}.{os.getpid()}.{uuid.uuid4().hex[:6]}.{tag}.tmp")


def _atomic_replace_binary(
    tmp_path: pathlib.Path, target: pathlib.Path, *, retries: int = 16, base_delay: float = 0.1
) -> None:
    """Atomically replace `target` with `tmp_path`, retrying brief Windows process/AV locks."""
    last_exc: PermissionError | None = None
    for attempt in range(max(1, retries)):
        try:
            os.replace(tmp_path, target)
            return
        except PermissionError as exc:
            last_exc = exc
            if attempt + 1 < retries:
                time.sleep(min(0.5, base_delay * (attempt + 1)))
                continue
        except Exception:
            tmp_path.unlink(missing_ok=True)
            raise
    tmp_path.unlink(missing_ok=True)
    raise RuntimeError(
        f"Cannot replace {target}: file is in use by a running process "
        f"(exit all antigravity-cli / agy sessions and retry). Original error: {last_exc}"
    ) from last_exc


def detect_binary_version(binary: pathlib.Path) -> str:
    """Detect the agy version by running `<binary> --version`, falling back to filename tag."""
    try:
        out = subprocess.run(
            [str(binary), "--version"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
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

    # 2. Skills (copy as real files — never symlinks; prune stale files)
    if SKILLS_SOURCE_DIR.is_dir():
        SKILLS_TARGET_DIR.mkdir(parents=True, exist_ok=True)
        for skill_dir in SKILLS_SOURCE_DIR.iterdir():
            if not skill_dir.is_dir() or skill_dir.is_symlink():
                continue
            skill_root = skill_dir.resolve()
            dst_dir = SKILLS_TARGET_DIR / skill_dir.name
            if dst_dir.is_symlink():
                dst_dir.unlink()
            dst_dir.mkdir(parents=True, exist_ok=True)
            expected_rels: set[pathlib.Path] = set()
            for item in skill_dir.rglob("*"):
                if item.is_symlink() or not item.is_file():
                    continue
                try:
                    if not item.resolve().is_relative_to(skill_root):
                        continue
                except OSError:
                    continue
                rel = item.relative_to(skill_dir)
                expected_rels.add(rel)
                dst_file = dst_dir / rel
                dst_file.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(item, dst_file)
            for root_str, dirnames, filenames in os.walk(dst_dir, topdown=False):
                root_path = pathlib.Path(root_str)
                for fn in filenames:
                    fp = root_path / fn
                    if fp.relative_to(dst_dir) not in expected_rels:
                        fp.unlink(missing_ok=True)
                for dn in dirnames:
                    dp = root_path / dn
                    try:
                        if dp.is_symlink():
                            dp.unlink()
                        elif not any(dp.iterdir()):
                            dp.rmdir()
                    except OSError:
                        pass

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
        tmp = _unique_tmp(HOOKS_TARGET_PATH, "hooks")
        try:
            tmp.write_text(json.dumps(hooks_obj, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
            os.replace(tmp, HOOKS_TARGET_PATH)
        except Exception:
            tmp.unlink(missing_ok=True)
            raise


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


def _parse_excluded_groups(cli_excludes: list[str] | None = None) -> tuple[str, ...]:
    """Combine `--exclude` flags and `AGY_NEO_EXCLUDE_GROUPS` env var (comma-separated)."""
    items: list[str] = []
    env_raw = os.environ.get("AGY_NEO_EXCLUDE_GROUPS", "")
    for part in env_raw.split(","):
        if part.strip():
            items.append(part.strip())
    for part in cli_excludes or ():
        for sub in part.split(","):
            if sub.strip():
                items.append(sub.strip())
    known = set(GROUP_SPEC_MAP)
    unknown = sorted({g for g in items if g not in known})
    if unknown:
        raise RuntimeError(f"Unknown excluded group(s): {', '.join(unknown)}")
    return tuple(dict.fromkeys(items))


def apply_patch(
    binary: pathlib.Path,
    sync_harness: bool = True,
    allow_degraded: bool = False,
    excluded_groups: tuple[str, ...] = (),
) -> int:
    """Apply configured patch groups from clean `.orig` backup onto `binary`."""
    if not binary.is_file():
        raise RuntimeError(f"Binary not found: {binary}")
    with _binary_lock(binary):
        version = detect_binary_version(binary)
        backup = backup_path_for(binary, version)
        if backup.resolve() == binary.resolve():
            raise RuntimeError(f"Refusing to patch backup file directly: {binary}")

        if not backup.is_file():
            raw = binary.read_bytes()
            # Validate clean stock binary before saving `.orig`
            pre_sites, _, _ = resolve_patch_plan(
                raw, version, strict=True, allow_degraded=allow_degraded, excluded_groups=excluded_groups
            )
            non_stock = [s.name for s in pre_sites if site_state(raw, s) != "stock"]
            if non_stock:
                raise RuntimeError(
                    f"Refusing to create clean backup {backup}: {binary} is not stock "
                    f"({len(non_stock)}/{len(pre_sites)} sites non-stock, e.g. {non_stock[0]}). "
                    f"Restore a clean stock binary first."
                )
            tmp_bak = _unique_tmp(backup, "orig")
            tmp_bak.write_bytes(raw)
            _atomic_replace_binary(tmp_bak, backup)
            print(f"Created clean backup: {backup}")
        else:
            raw = backup.read_bytes()

        sites, applied_groups, skipped = resolve_patch_plan(
            raw, version, strict=True, allow_degraded=allow_degraded, excluded_groups=excluded_groups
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

        tmp_out = _unique_tmp(binary, "patched")
        tmp_out.write_bytes(buf)
        _atomic_replace_binary(tmp_out, binary)

        written = binary.read_bytes()
        failed = [s.name for s in sites if site_state(written, s) != "patched"]
        if failed:
            tmp_rb = _unique_tmp(binary, "rollback")
            shutil.copy2(backup, tmp_rb)
            _atomic_replace_binary(tmp_rb, binary)
            raise RuntimeError(
                f"Post-apply verification failed ({len(failed)}/{len(sites)} sites not patched, "
                f"e.g. {failed[0]}); restored clean backup {backup}"
            )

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


def find_backup_for_revert(binary: pathlib.Path, explicit_backup: pathlib.Path | None = None) -> pathlib.Path:
    """Locate the `.orig` backup for `binary` without requiring `binary` to execute."""
    if explicit_backup is not None:
        if not explicit_backup.is_file():
            raise RuntimeError(f"Backup not found: {explicit_backup}")
        return explicit_backup

    try:
        version = detect_binary_version(binary)
    except RuntimeError:
        version = None

    if version is not None:
        cand = backup_path_for(binary, version)
        if cand.is_file() and cand.resolve() != binary.resolve():
            return cand

    matches = sorted(
        p for p in binary.parent.glob(f"{binary.name}.v*.orig") if p.is_file() and p.resolve() != binary.resolve()
    )
    if len(matches) == 1:
        return matches[0]
    if len(matches) > 1:
        listed = ", ".join(str(m) for m in matches)
        raise RuntimeError(f"Multiple backups found for {binary}; specify --backup <path>: {listed}")
    raise RuntimeError(f"Backup not found for {binary} (no {binary.name}.v*.orig in {binary.parent})")


def revert_patch(binary: pathlib.Path, backup: pathlib.Path | None = None) -> int:
    """Restore `binary` from its `.orig` backup."""
    with _binary_lock(binary):
        bak = find_backup_for_revert(binary, explicit_backup=backup)
        tmp_out = _unique_tmp(binary, "revert")
        shutil.copy2(bak, tmp_out)
        _atomic_replace_binary(tmp_out, binary)
    print(f"Reverted {binary} from {bak} (sha256={sha256_file(binary)})")
    return 0


def print_status(
    binary: pathlib.Path, verbose: bool = False, excluded_groups: tuple[str, ...] = ()
) -> int:
    """Inspect patch state across all groups."""
    if not binary.is_file():
        print(f"Binary not found: {binary}", file=sys.stderr)
        return 2
    version = detect_binary_version(binary)
    backup = backup_path_for(binary, version)
    data = binary.read_bytes()
    groups = resolve_site_groups(data, version, strict=False)
    excluded = set(excluded_groups)

    total = 0
    patched_cnt = 0
    stock_cnt = 0
    unknown_cnt = 0
    active_groups = 0
    errors: list[str] = []

    print(f"Binary : {binary} (v{version}, {len(data):,} bytes)")
    print(f"Backup : {backup} ({'present' if backup.is_file() else 'missing'})")

    for name, res in groups.items():
        tier = GROUP_SPEC_MAP[name].tier if name in GROUP_SPEC_MAP else "core"
        if name in excluded:
            if verbose:
                print(f"  [SKIP ] {name:18s} [{tier:8s}] excluded")
            continue
        active_groups += 1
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
    excl_note = f"; excluded={len(excluded)}" if excluded else ""
    print(f"Status : {summary} ({patched_cnt}/{total} sites across {active_groups} groups; stock={stock_cnt}, unknown={unknown_cnt}{excl_note})")
    return 0


def main(description: str | None = None) -> int:
    ap = argparse.ArgumentParser(description=description or "Windows x86-64 patcher for Google Antigravity CLI (agy).")
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument("--status", action="store_true", help="Inspect current patch state")
    mode.add_argument("--apply", action="store_true", help="Apply all patch groups from clean backup")
    mode.add_argument("--revert", action="store_true", help="Restore stock binary from backup")
    ap.add_argument("--binary", type=pathlib.Path, default=None, help="Target antigravity-cli.exe path")
    ap.add_argument("--backup", type=pathlib.Path, default=None, help="Explicit .orig backup path for --revert")
    ap.add_argument("--set-window", metavar="SPEC", help="Set AUTO_COMPACT_WINDOW in agy-neo.conf (e.g. 512K, 800K, 80%%)")
    ap.add_argument("--no-sync", action="store_true", help="Skip syncing skills, hook, and agy-neo.conf on --apply")
    ap.add_argument(
        "--exclude",
        action="append",
        default=[],
        metavar="GROUP",
        help="Exclude one or more patch groups (repeatable or comma-separated; also reads AGY_NEO_EXCLUDE_GROUPS)",
    )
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

    excluded = _parse_excluded_groups(args.exclude)
    binary = args.binary or resolve_default_binary()
    if args.apply:
        return apply_patch(
            binary,
            sync_harness=not args.no_sync,
            allow_degraded=args.allow_degraded,
            excluded_groups=excluded,
        )
    if args.revert:
        return revert_patch(binary, backup=args.backup)
    return print_status(binary, verbose=args.verbose, excluded_groups=excluded)
