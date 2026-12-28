#!/usr/bin/env python3
"""Verify PE32+ x86-64 patch resolution, apply/idempotency/runtime/revert, and harness guards."""

from __future__ import annotations

import argparse
import http.server
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest.mock
import uuid

from agy_patch_win import disasm
from agy_patch_win.caves import FUNC_FLAG_CAVE, FUNC_FLAG_OFFSET, pclntab_func_flag_offset
from agy_patch_win.ops import (
    _atomic_replace_binary,
    _binary_lock,
    apply_patch,
    detect_binary_version,
    find_backup_for_revert,
    resolve_default_binary,
    revert_patch,
    site_state,
)
from agy_patch_win.paths import backup_path_for
from agy_patch_win.pe import GOPCLN_MAGIC_120, PEInfo, PESection, parse_pe, sha256_file
from agy_patch_win.registry import (
    GROUP_SPECS,
    GroupSpec,
    apply_symbol_aliases,
    inherit_upstream_symbol_aliases,
    plan_patch_groups,
    resolve_patch_sites,
)
from agy_patch_win.x64 import PatchSite
from hooks.audio_read_guard import evaluate_payload


def verify_audio_guard() -> None:
    """Run unit tests on hooks/audio_read_guard.py."""
    with tempfile.TemporaryDirectory(prefix="agy-guard-test-") as td:
        td_path = pathlib.Path(td)
        small_wav = td_path / "small.wav"
        mid_wav = td_path / "mid.wav"
        large_wav = td_path / "large.wav"
        large_mp3 = td_path / "large.mp3"
        note_txt = td_path / "note.txt"
        small_wav.write_bytes(b"\x00" * 1024)
        mid_wav.write_bytes(b"\x00" * (1024 * 1024))
        large_wav.write_bytes(b"\x00" * (2500 * 1024))
        large_mp3.write_bytes(b"\x00" * (11 * 1024 * 1024))
        note_txt.write_text("hello", encoding="utf-8")

        res_small = json.loads(evaluate_payload(json.dumps({"toolCall": {"args": {"Path": str(small_wav)}}})))
        assert res_small["decision"] == "allow", f"small wav should allow: {res_small}"

        res_mid = json.loads(evaluate_payload(json.dumps({"toolCall": {"args": {"Path": str(mid_wav)}}})))
        assert res_mid["decision"] == "allow", f"1 MB wav should allow under 2 MB limit: {res_mid}"

        res_large_wav = json.loads(evaluate_payload(json.dumps({"toolCall": {"args": {"Path": str(large_wav)}}})))
        assert res_large_wav["decision"] == "deny" and "ffmpeg" in res_large_wav["reason"], res_large_wav

        res_large_mp3 = json.loads(evaluate_payload(json.dumps({"toolCall": {"args": {"AbsolutePath": str(large_mp3)}}})))
        assert res_large_mp3["decision"] == "deny" and "10 MB" in res_large_mp3["reason"], res_large_mp3

        res_txt = json.loads(evaluate_payload(json.dumps({"toolCall": {"args": {"Path": str(note_txt)}}})))
        assert res_txt["decision"] == "allow", res_txt

        res_other_tool = json.loads(evaluate_payload(json.dumps({"toolCall": {"args": {"CommandLine": "echo test.wav"}}})))
        assert res_other_tool["decision"] == "allow", res_other_tool
    print("[OK] hooks/audio_read_guard.py unit tests passed (6 cases)")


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

    # 5. User exclusions toggle Windows extras / context-window-ui cleanly and cascade dependencies
    _, applied_ex, skipped_ex = plan_patch_groups(
        dummy_ok, excluded_groups=("prompt-pins", "keepalive-interval", "oauth-custom-models", "context-window-ui")
    )
    assert set(skipped_ex) == {"prompt-pins", "keepalive-interval", "oauth-custom-models", "context-window-ui"}, skipped_ex
    assert len(applied_ex) == len(GROUP_SPECS) - 4
    _, applied_ex_ka, skipped_ex_ka = plan_patch_groups(dummy_ok, excluded_groups=("cache-keepalive",))
    assert set(skipped_ex_ka) == {"cache-keepalive", "keepalive-interval"}, skipped_ex_ka
    _, applied_ex_cw, skipped_ex_cw = plan_patch_groups(dummy_ok, excluded_groups=("context-window",))
    assert set(skipped_ex_cw) == {"context-window", "context-window-ui"}, skipped_ex_cw
    print("[OK] core/cosmetic tiering, exclusions & degradation unit tests passed (6 cases)")


def verify_ops_safety() -> None:
    """Run hermetic unit tests for backup naming, lock recovery, stock purity, and no-exec revert."""
    assert backup_path_for(pathlib.Path("antigravity-cli.exe.v1.5.25.orig"), "1.5.25") == pathlib.Path(
        "antigravity-cli.exe.v1.5.25.orig"
    )

    with tempfile.TemporaryDirectory(prefix="agy-ops-test-") as td:
        td_path = pathlib.Path(td)
        exe = td_path / "antigravity-cli.exe"
        exe.write_bytes(b"NOT_A_PE_BINARY")
        bak25 = td_path / "antigravity-cli.exe.v1.5.25.orig"
        bak25.write_bytes(b"STOCK_25")

        # 1. Revert lookup succeeds without executing corrupted binary
        assert find_backup_for_revert(exe) == bak25

        # 2. Ambiguous multiple backups fail unless --backup is given
        bak24 = td_path / "antigravity-cli.exe.v1.5.24.orig"
        bak24.write_bytes(b"STOCK_24")
        try:
            find_backup_for_revert(exe)
            raise AssertionError("Expected RuntimeError when multiple backups exist")
        except RuntimeError as exc:
            assert "--backup" in str(exc), exc
        assert find_backup_for_revert(exe, explicit_backup=bak24) == bak24

        # 3. Lock blocks concurrent acquirer and recovers stale dead-PID lock
        with _binary_lock(exe, timeout=1.0):
            try:
                with _binary_lock(exe, timeout=0.1):
                    raise AssertionError("Expected _binary_lock to fail while held by live PID")
            except RuntimeError:
                pass
        lock_file = exe.with_name(f".{exe.name}.patch.lock")
        lock_file.write_text("999999\n0\n", encoding="utf-8")
        with _binary_lock(exe, timeout=1.0):
            assert lock_file.is_file()
        assert not lock_file.exists()

        # 4. apply_patch refuses to save non-stock binary as clean .orig backup
        non_stock_exe = td_path / "patched-only.exe"
        non_stock_exe.write_bytes(b"\xc3")
        dummy_site = PatchSite("dummy", "dummy:site", 0x140001000, 0, b"\x90", b"\xc3")
        with (
            unittest.mock.patch("agy_patch_win.ops.detect_binary_version", return_value="1.5.25"),
            unittest.mock.patch(
                "agy_patch_win.ops.resolve_patch_plan",
                return_value=((dummy_site,), ("dummy",), {}),
            ),
        ):
            try:
                apply_patch(non_stock_exe, sync_harness=False)
                raise AssertionError("Expected apply_patch to reject non-stock backup creation")
            except RuntimeError as exc:
                assert "not stock" in str(exc), exc
        assert not (td_path / "patched-only.exe.v1.5.25.orig").exists()

        # 5. _atomic_replace_binary retries transient PermissionError locks
        dst = td_path / "retry-target.exe"
        src = td_path / "retry-src.tmp"
        dst.write_bytes(b"OLD")
        src.write_bytes(b"NEW")
        real_replace = os.replace
        calls = {"n": 0}

        def flaky_replace(a: object, b: object) -> None:
            calls["n"] += 1
            if calls["n"] < 3:
                raise PermissionError(5, "Access is denied")
            real_replace(a, b)  # type: ignore[arg-type]

        with unittest.mock.patch("agy_patch_win.ops.os.replace", side_effect=flaky_replace):
            _atomic_replace_binary(src, dst, retries=5, base_delay=0.001)
        assert calls["n"] == 3 and dst.read_bytes() == b"NEW" and not src.exists()
    print("[OK] ops safety unit tests passed (5 cases)")


def verify_upstream_alias_inheritance() -> None:
    """Run hermetic unit tests for inheriting upstream `any_of` symbol aliases."""
    win_auto_resume = GroupSpec(
        name="auto-resume",
        required=("interruptedConversationIDs",),
        any_of=(),
        resolve=lambda d, p, f, v, s: (),
    )
    win_monitors = GroupSpec(
        name="tool-monitors",
        required=(),
        any_of=(("isMonitorEnabledCore", "isMonitorEnabled"),),
        resolve=lambda d, p, f, v, s: (),
    )
    win_keepalive = GroupSpec(
        name="cache-keepalive",
        required=("ccpaGenerate",),
        any_of=((("buildGatewayHTTPRequest",), ("StreamGenerateContentFromGateway", "GenerateContentFromGateway")),),
        resolve=lambda d, p, f, v, s: (),
    )
    up_specs = (
        GroupSpec(
            name="auto-resume",
            required=(),
            any_of=(("interruptedConversationIDsV2", "interruptedConversationIDs"),),
            resolve=lambda d, p, f, v, s: (),
        ),
        GroupSpec(
            name="tool-monitors",
            required=(),
            any_of=(("isMonitorEnabledV3", "isMonitorEnabledCore", "isMonitorEnabled"),),
            resolve=lambda d, p, f, v, s: (),
        ),
        win_keepalive,
    )

    enriched, aliases = inherit_upstream_symbol_aliases((win_auto_resume, win_monitors, win_keepalive), up_specs)

    # 1. Promoting a required symbol to any_of and binding fallback alias when new upstream symbol resolves
    assert enriched[0].required == (), enriched[0]
    assert enriched[0].any_of == (("interruptedConversationIDsV2", "interruptedConversationIDs"),), enriched[0]
    eff_resume = apply_symbol_aliases(win_auto_resume, {"interruptedConversationIDsV2": (0x100, 0x120)}, aliases["auto-resume"])
    assert eff_resume["interruptedConversationIDs"] == (0x100, 0x120), eff_resume

    # 2. Extending an existing any_of tuple and preserving native hits without overwriting
    assert enriched[1].any_of == (("isMonitorEnabledV3", "isMonitorEnabledCore", "isMonitorEnabled"),), enriched[1]
    eff_v3 = apply_symbol_aliases(win_monitors, {"isMonitorEnabledV3": (0x200, 0x220)}, aliases["tool-monitors"])
    assert eff_v3["isMonitorEnabledCore"] == (0x200, 0x220) and eff_v3["isMonitorEnabled"] == (0x200, 0x220), eff_v3
    eff_native = apply_symbol_aliases(win_monitors, {"isMonitorEnabled": (0x300, 0x320)}, aliases["tool-monitors"])
    assert "isMonitorEnabledCore" not in eff_native, eff_native

    # 3. Compound tuple-of-tuples any_of (e.g. cache-keepalive) stays untouched
    assert enriched[2].any_of == win_keepalive.any_of, enriched[2]
    assert "cache-keepalive" not in aliases, aliases
    print("[OK] upstream symbol-alias inheritance unit tests passed (3 cases)")


def verify_cave_pclntab_guards() -> None:
    """Run hermetic unit tests for `pclntab_func_flag_offset` runtime ABI guards (iced-x86 & stdlib fallback)."""
    import struct

    text_va = 0x140001000
    rdata_va = 0x140010000
    text_raw = 0x400
    rdata_raw = 0x1400
    buf = bytearray(0x2000)

    # Synthesize runtime.isAsyncSafePoint & runtime.(*unwinder).resolveInternal guard snippets in `.text`
    asp_off = text_raw + 0x10
    asp_code = bytes.fromhex("0fb67a2940f6c7040f8510000000c3")
    buf[asp_off : asp_off + len(asp_code)] = asp_code
    asp_bounds = (asp_off, asp_off + len(asp_code))

    unw_off = text_raw + 0x40
    unw_code = bytes.fromhex("440fb64a2941f6c101740866440fd67820eb0441f6c102c3")
    buf[unw_off : unw_off + len(unw_code)] = unw_code
    unw_bounds = (unw_off, unw_off + len(unw_code))

    func_off = text_raw + 0x100
    func_rel = func_off - text_raw

    # Synthesize minimal Go 1.20+ pclntab in `.rdata`
    pcln_off = rdata_raw + 0x40
    functab_rel = 0x80
    functab_off = pcln_off + functab_rel
    info_rel = 0x20
    fi = functab_off + info_rel
    struct.pack_into("<IBBBB", buf, pcln_off, GOPCLN_MAGIC_120, 0, 0, 1, 8)
    struct.pack_into("<QQQQQQQQ", buf, pcln_off + 8, 1, 0, text_va, 0x60, 0, 0, 0, functab_rel)
    struct.pack_into("<II", buf, functab_off, func_rel, info_rel)
    struct.pack_into("<I", buf, functab_off + 8, func_rel + 0x100)
    struct.pack_into("<I", buf, fi, func_rel)
    flag_off = fi + FUNC_FLAG_OFFSET
    buf[flag_off] = 0x00

    tsec = PESection(".text", text_va, 0x1000, text_raw, 0x1000)
    rsec = PESection(".rdata", rdata_va, 0xC00, rdata_raw, 0xC00)
    pe = PEInfo(
        image_base=0x140000000,
        opt_off=0,
        cert_dir_off=0,
        cert_dir_size=0,
        checksum_off=0,
        sections={".text": tsec, ".rdata": rsec},
        section_list=(tsec, rsec),
        pclntab_off=pcln_off,
        pclntab_va=rdata_va + (pcln_off - rdata_raw),
        nfunc=1,
        text_va=text_va,
        funcname_base=pcln_off + 0x60,
        functab_base=functab_off,
        noptrbss_lo=0,
        noptrbss_hi=0,
        types_va=0,
        etypes_va=0,
    )

    modes = [False, True] if disasm.HAS_ICED_X86 else [False]
    orig_flag = disasm.HAS_ICED_X86
    try:
        for use_iced in modes:
            disasm.HAS_ICED_X86 = use_iced
            # 1. Stock flag (0x00) and patched flag (FUNC_FLAG_CAVE) both resolve cleanly
            buf[flag_off] = 0x00
            assert pclntab_func_flag_offset(buf, pe, func_off, asp_bounds, unw_bounds) == flag_off
            buf[flag_off] = FUNC_FLAG_CAVE
            assert pclntab_func_flag_offset(buf, pe, func_off, asp_bounds, unw_bounds) == flag_off

            # 2. Unexpected _func.flag fails loudly
            buf[flag_off] = 0x02
            try:
                pclntab_func_flag_offset(buf, pe, func_off, asp_bounds, unw_bounds)
                raise AssertionError("Expected RuntimeError for unexpected _func.flag")
            except RuntimeError as exc:
                assert "Unexpected _func.flag" in str(exc), exc
            buf[flag_off] = 0x00

            # 3. Corrupted isAsyncSafePoint offset fails loudly
            bad_asp = bytearray(buf)
            bad_asp[asp_off + 3] = 0x2A
            try:
                pclntab_func_flag_offset(bad_asp, pe, func_off, asp_bounds, unw_bounds)
                raise AssertionError("Expected RuntimeError for shifted isAsyncSafePoint offset")
            except RuntimeError as exc:
                assert "isAsyncSafePoint" in str(exc), exc

            # 4. Corrupted unwinder FuncFlagTopFrame check fails loudly
            bad_unw = bytearray(buf)
            bad_unw[unw_off + 8] = 0x04
            try:
                pclntab_func_flag_offset(bad_unw, pe, func_off, asp_bounds, unw_bounds)
                raise AssertionError("Expected RuntimeError for broken unwinder FuncFlagTopFrame guard")
            except RuntimeError as exc:
                assert "resolveInternal" in str(exc), exc
    finally:
        disasm.HAS_ICED_X86 = orig_flag

    print(f"[OK] pclntab leaf-cave ABI guard unit tests passed (4 cases x {len(modes)} mode(s))")


def _run_exe_check(binary: pathlib.Path, args: list[str], expect_version: str | None = None) -> None:
    res = subprocess.run(
        [str(binary), *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=20,
        check=False,
    )
    if res.returncode != 0:
        raise RuntimeError(f"{binary.name} {' '.join(args)} failed (rc={res.returncode}): {res.stderr}")
    if expect_version is not None:
        combined = (res.stdout or "") + "\n" + (res.stderr or "")
        if expect_version not in combined:
            raise RuntimeError(f"Expected version {expect_version!r} in output, got: {combined!r}")


def verify_wire_loopback(
    binary: pathlib.Path, *, model: str = "gemini-4-neon-medium", timeout: int = 90
) -> dict[str, object]:
    """Run an offline loopback GenerateContent check against `127.0.0.1` using zero API quota."""
    captured: list[tuple[str, str, bytes]] = []

    class _LoopbackHandler(http.server.BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", 0))
            body = self.rfile.read(length) if length > 0 else b""
            captured.append(("POST", self.path, body))
            resp = json.dumps(
                {"error": {"code": 500, "message": "captured", "status": "INTERNAL"}}
            ).encode("utf-8")
            self.send_response(500)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(resp)))
            self.end_headers()
            self.wfile.write(resp)

        def do_GET(self) -> None:
            captured.append(("GET", self.path, b""))
            self.send_response(404)
            self.end_headers()

        def log_message(self, format: str, *args: object) -> None:
            return

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _LoopbackHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    state_name = f".agy-probe-wire-{uuid.uuid4().hex[:10]}"
    state_dir = pathlib.Path.home() / ".gemini" / state_name
    work_dir = pathlib.Path(tempfile.mkdtemp(prefix="agy-wire-work-"))
    env = {
        k: v
        for k, v in os.environ.items()
        if not k.startswith("AGY_LLM_GATEWAY")
        and k.upper() not in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY")
    }
    env["GEMINI_API_KEY"] = "capture"
    env["GOOGLE_GEMINI_BASE_URL"] = f"http://127.0.0.1:{port}"
    env["NO_PROXY"] = "127.0.0.1,localhost"
    env["AGY_CLI_DISABLE_AUTO_UPDATE"] = "true"

    t0 = time.monotonic()
    try:
        state_dir.mkdir(parents=True, exist_ok=True)
        cmd = [
            str(binary),
            f"--app_data_dir={state_name}",
            "--settings",
            json.dumps({"modelProvider": "gemini"}),
            "--model",
            model,
            "--print",
            "say hi",
        ]
        proc = subprocess.run(
            cmd,
            cwd=work_dir,
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )
        elapsed = time.monotonic() - t0
    finally:
        server.shutdown()
        server.server_close()
        shutil.rmtree(state_dir, ignore_errors=True)
        shutil.rmtree(work_dir, ignore_errors=True)

    gen_reqs = [(p, b) for m, p, b in captured if m == "POST" and "GenerateContent" in p]
    if not gen_reqs:
        req_summary = [(m, p, len(b)) for m, p, b in captured]
        raise RuntimeError(
            f"Loopback wire capture missed GenerateContent (rc={proc.returncode}, requests={req_summary})\n"
            f"stdout={proc.stdout[:400]!r}\nstderr={proc.stderr[:400]!r}"
        )

    req_path, req_body = gen_reqs[0]
    payload = json.loads(req_body.decode("utf-8"))
    parts = payload.get("systemInstruction", {}).get("parts", [])
    system_text = "\n".join(p.get("text", "") for p in parts if isinstance(p, dict))
    if len(system_text) <= 1000 or "<identity>" not in system_text:
        raise RuntimeError(
            f"Unexpected captured systemInstruction (len={len(system_text)}, has_identity={'<identity>' in system_text})"
        )
    if "<work_efficiently>" in system_text:
        raise RuntimeError("Patched binary still emitted <work_efficiently> in systemInstruction")

    gen_cfg = payload.get("generationConfig")
    if not isinstance(gen_cfg, dict) or int(gen_cfg.get("maxOutputTokens", 0)) < 65536:
        raise RuntimeError(f"Unexpected captured generationConfig: {gen_cfg!r}")

    return {
        "path": req_path,
        "system_len": len(system_text),
        "max_output_tokens": int(gen_cfg["maxOutputTokens"]),
        "elapsed_s": elapsed,
        "captured_requests": len(captured),
    }


def probe_binary(src_binary: pathlib.Path, in_place: bool = False, *, wire: bool = False) -> None:
    if not src_binary.is_file():
        raise FileNotFoundError(f"Binary not found: {src_binary}")

    with tempfile.TemporaryDirectory(prefix="agy-probe-") as td:
        if in_place:
            target = src_binary
        else:
            clean_name = re.sub(r"\.v\d+\.\d+\.\d+\.orig$", "", src_binary.name) or src_binary.name
            target = pathlib.Path(td) / clean_name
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
        sha_after_first = sha256_file(target)
        print(f"[OK] Post-apply state verified: {p_ok}/{len(patched_sites)} patched, stock=0, unknown=0")

        # 3. Idempotent re-apply
        assert apply_patch(target, sync_harness=False) == 0
        sha_after_reapply = sha256_file(target)
        if sha_after_reapply != sha_after_first:
            raise RuntimeError(
                f"Idempotent re-apply altered binary: first={sha_after_first[:16]}, reapply={sha_after_reapply[:16]}"
            )
        print("[OK] Idempotent re-apply verified")

        # 4. Runtime execution checks (--version, --help, optional loopback wire)
        _run_exe_check(target, ["--version"], expect_version=version)
        _run_exe_check(target, ["--help"])
        print(f"[OK] Runtime checks (--version -> {version}, --help -> rc=0) passed")
        if wire:
            info = verify_wire_loopback(target)
            print(
                f"[OK] Loopback wire check passed ({info['path']}, sys_len={info['system_len']}, "
                f"work_efficiently=absent, maxOutputTokens={info['max_output_tokens']}, {info['elapsed_s']:.2f}s)"
            )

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
            encoding="utf-8",
            errors="replace",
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
    ap.add_argument("--wire", action="store_true", help="Also run zero-quota local loopback GenerateContent check on the patched binary.")
    ap.add_argument("--wire-only", action="store_true", help="Only run loopback wire behavioral check against --binary without patching/reverting.")
    args = ap.parse_args()

    verify_audio_guard()
    verify_degradation_plan()
    verify_ops_safety()
    verify_upstream_alias_inheritance()
    verify_cave_pclntab_guards()
    if args.wire_only:
        binary = args.binary or resolve_default_binary()
        info = verify_wire_loopback(binary)
        print(
            f"[OK] Loopback wire check passed ({info['path']}, sys_len={info['system_len']}, "
            f"work_efficiently=absent, maxOutputTokens={info['max_output_tokens']}, {info['elapsed_s']:.2f}s)"
        )
        return 0
    if not args.guards_only:
        binary = args.binary or resolve_default_binary()
        probe_binary(binary, in_place=args.in_place, wire=args.wire)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
