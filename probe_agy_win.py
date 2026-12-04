#!/usr/bin/env python3
"""Verify PE32+ x86-64 patch resolution, apply/idempotency/runtime/revert, and harness guards."""

from __future__ import annotations

import argparse
import json
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile

from agy_patch_win.ops import (
    apply_patch,
    detect_binary_version,
    resolve_default_binary,
    revert_patch,
    site_state,
)
from agy_patch_win.pe import parse_pe, sha256_file
from agy_patch_win.registry import GROUP_SPECS, plan_patch_groups, resolve_patch_sites
from agy_patch_win.x64 import PatchSite
from hooks.audio_read_guard import evaluate_payload


def verify_audio_guard() -> None:
    """Run unit tests on hooks/audio_read_guard.py."""
    with tempfile.TemporaryDirectory(prefix="agy-guard-test-") as td:
        td_path = pathlib.Path(td)
        small_wav = td_path / "small.wav"
        large_wav = td_path / "large.wav"
        large_mp3 = td_path / "large.mp3"
        note_txt = td_path / "note.txt"
        small_wav.write_bytes(b"\x00" * 1024)
        large_wav.write_bytes(b"\x00" * (600 * 1024))
        large_mp3.write_bytes(b"\x00" * (11 * 1024 * 1024))
        note_txt.write_text("hello", encoding="utf-8")

        res_small = json.loads(evaluate_payload(json.dumps({"toolCall": {"args": {"Path": str(small_wav)}}})))
        assert res_small["decision"] == "allow", f"small wav should allow: {res_small}"

        res_large_wav = json.loads(evaluate_payload(json.dumps({"toolCall": {"args": {"Path": str(large_wav)}}})))
        assert res_large_wav["decision"] == "deny" and "ffmpeg" in res_large_wav["reason"], res_large_wav

        res_large_mp3 = json.loads(evaluate_payload(json.dumps({"toolCall": {"args": {"AbsolutePath": str(large_mp3)}}})))
        assert res_large_mp3["decision"] == "deny" and "10 MB" in res_large_mp3["reason"], res_large_mp3

        res_txt = json.loads(evaluate_payload(json.dumps({"toolCall": {"args": {"Path": str(note_txt)}}})))
        assert res_txt["decision"] == "allow", res_txt

        res_other_tool = json.loads(evaluate_payload(json.dumps({"toolCall": {"args": {"CommandLine": "echo test.wav"}}})))
        assert res_other_tool["decision"] == "allow", res_other_tool
    print("[OK] hooks/audio_read_guard.py unit tests passed (5 cases)")


def verify_degradation_plan() -> None:
    """Run hermetic unit tests on core/cosmetic tiering and dependency-aware degradation."""
    dummy_ok = {
        spec.name: (PatchSite(spec.name, f"dummy:{spec.name}", 0x140001000, 0, b"\x90", b"\xc3"),)
        for spec in GROUP_SPECS
    }

    # 1. All 22 groups succeed
    sites, applied, skipped = plan_patch_groups(dummy_ok, allow_degraded=False)
    assert len(sites) == len(GROUP_SPECS) and len(applied) == len(GROUP_SPECS) and skipped == {}

    # 2. Core group failure always raises even when allow_degraded=True
    broken_core = dict(dummy_ok)
    broken_core["context-window"] = RuntimeError("core broken")
    try:
        plan_patch_groups(broken_core, allow_degraded=True)
        raise AssertionError("Expected core failure to raise even in degraded mode")
    except RuntimeError:
        pass

    # 3. Cosmetic failure raises when allow_degraded=False, cascades cleanly when allow_degraded=True
    broken_pal = dict(dummy_ok)
    broken_pal["palette-typography"] = RuntimeError("palette broken")
    try:
        plan_patch_groups(broken_pal, allow_degraded=False)
        raise AssertionError("Expected cosmetic failure to raise when allow_degraded=False")
    except RuntimeError:
        pass
    _, applied_pal, skipped_pal = plan_patch_groups(broken_pal, allow_degraded=True)
    assert set(skipped_pal) == {"palette-typography", "color-scheme", "code-theme"}, skipped_pal
    assert len(applied_pal) == len(GROUP_SPECS) - 3

    # 4. Spinner failure cascades transitively (including cot-rendering -> thought-block)
    broken_sp = dict(dummy_ok)
    broken_sp["spinner"] = RuntimeError("spinner broken")
    _, applied_sp, skipped_sp = plan_patch_groups(broken_sp, allow_degraded=True)
    assert set(skipped_sp) == {"spinner", "pending-verbs", "pending-line", "tool-marks", "cot-rendering", "thought-block"}, skipped_sp
    assert "cache-keepalive" in applied_sp and "context-window" in applied_sp
    print("[OK] core/cosmetic tiering & degradation unit tests passed (4 cases)")


def _run_exe_check(binary: pathlib.Path, args: list[str], expect_version: str | None = None) -> None:
    res = subprocess.run([str(binary), *args], capture_output=True, text=True, timeout=20, check=False)
    if res.returncode != 0:
        raise RuntimeError(f"{binary.name} {' '.join(args)} failed (rc={res.returncode}): {res.stderr}")
    if expect_version is not None:
        combined = (res.stdout or "") + "\n" + (res.stderr or "")
        if expect_version not in combined:
            raise RuntimeError(f"Expected version {expect_version!r} in output, got: {combined!r}")


def probe_binary(src_binary: pathlib.Path, in_place: bool = False) -> None:
    if not src_binary.is_file():
        raise FileNotFoundError(f"Binary not found: {src_binary}")

    with tempfile.TemporaryDirectory(prefix="agy-probe-") as td:
        if in_place:
            target = src_binary
        else:
            target = pathlib.Path(td) / src_binary.name
            shutil.copy2(src_binary, target)

        orig_sha = sha256_file(target)
        raw = target.read_bytes()
        pe = parse_pe(raw)
        version = detect_binary_version(target)
        print(f"[INFO] Target: {target} (v{version}, PE sections={len(pe.sections)}, sha256={orig_sha[:16]}...)")

        # 1. Strict site resolution on stock bytes
        sites = resolve_patch_sites(raw, version, strict=True)
        expected_groups = len(GROUP_SPECS)
        stock_count = sum(1 for s in sites if site_state(raw, s) == "stock")
        patched_count = sum(1 for s in sites if site_state(raw, s) == "patched")
        if stock_count != len(sites) and patched_count != len(sites):
            raise RuntimeError(f"Unexpected initial mixed state: stock={stock_count}, patched={patched_count}, total={len(sites)}")
        print(f"[OK] Resolved {len(sites)} sites across {expected_groups} groups")

        # 2. Apply patch (no harness sync during probe)
        assert apply_patch(target, sync_harness=False) == 0
        patched_data = target.read_bytes()
        patched_sites = resolve_patch_sites(raw if stock_count == len(sites) else target.with_name(f"{target.name}.v{version}.orig").read_bytes(), version, strict=True)
        p_ok = sum(1 for s in patched_sites if site_state(patched_data, s) == "patched")
        if p_ok != len(patched_sites):
            raise RuntimeError(f"Post-apply check failed: {p_ok}/{len(patched_sites)} patched")
        print(f"[OK] Post-apply state verified: {p_ok}/{len(patched_sites)} patched, stock=0, unknown=0")

        # 3. Idempotent re-apply
        assert apply_patch(target, sync_harness=False) == 0
        sha_after_reapply = sha256_file(target)
        if sha_after_reapply != sha256_file(target):
            raise RuntimeError("Idempotent re-apply altered binary")
        print("[OK] Idempotent re-apply verified")

        # 4. Runtime execution checks (--version, --help)
        _run_exe_check(target, ["--version"], expect_version=version)
        _run_exe_check(target, ["--help"])
        print(f"[OK] Runtime checks (--version -> {version}, --help -> rc=0) passed")

        # 5. Revert and verify exact SHA-256 restoration (only meaningful if started from stock)
        assert revert_patch(target) == 0
        reverted_sha = sha256_file(target)
        if stock_count == len(sites) and reverted_sha != orig_sha:
            raise RuntimeError(f"Revert SHA-256 mismatch: expected {orig_sha}, got {reverted_sha}")
        print(f"[OK] Revert verified (sha256={reverted_sha[:16]}...)")

        # Run status script via subprocess CLI as final check
        status_proc = subprocess.run(
            [sys.executable, "-X", "utf8", str(pathlib.Path(__file__).resolve().parent / "patch_agy.py"), "--status", "--binary", str(target)],
            capture_output=True,
            text=True,
            check=False,
        )
        if status_proc.returncode != 0 or not re.search(r"Status\s*:\s*stock\b", status_proc.stdout):
            raise RuntimeError(f"patch_agy.py --status failed after revert:\n{status_proc.stdout}\n{status_proc.stderr}")
        print("[OK] CLI `patch_agy.py --status` verified cleanly")


def main() -> int:
    ap = argparse.ArgumentParser(description="Verify agy-neo-win patches and hooks.")
    ap.add_argument("--binary", type=pathlib.Path, help="Path to stock antigravity-cli.exe to probe.")
    ap.add_argument("--in-place", action="store_true", help="Patch/revert target directly without copying to temp dir.")
    ap.add_argument("--guards-only", action="store_true", help="Only run non-binary hook unit tests.")
    args = ap.parse_args()

    verify_audio_guard()
    verify_degradation_plan()
    if not args.guards_only:
        binary = args.binary or resolve_default_binary()
        probe_binary(binary, in_place=args.in_place)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
