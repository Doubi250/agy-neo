#!/usr/bin/env python3
"""Headless Claude Code auto-healer triggered when Scoop agy-neo patching fails on Windows x64."""

from __future__ import annotations

import argparse
import ctypes
import datetime as _dt
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import time
import uuid
from typing import Any

import sync_upstream
from agy_patch_win.ops import detect_binary_version, resolve_default_binary
from agy_patch_win.pe import sha256_file

ROOT = pathlib.Path(__file__).resolve().parent
APP_DATA_DIR = pathlib.Path.home() / ".gemini" / "antigravity-cli"
LOCK_PATH = APP_DATA_DIR / "auto_heal.lock"
STATE_PATH = APP_DATA_DIR / "auto_heal_state.json"
LOG_DIR = APP_DATA_DIR / "auto-heal-logs"
UPSTREAM_STATE_PATH = ROOT / "upstream_state.json"
TARGET_GH_REPO = "Doubi250/agy-neo"

FORBIDDEN_UPSTREAM_PREFIXES: tuple[str, ...] = (
    "agy_patch/",
    "probe_agy.py",
    "capture_prompt.py",
    "check_agy_update.py",
    "prompt_templates.py",
    "statusline.sh",
    "title.sh",
    "site_shapes.json",
    "templates/v1.5.11/",
    "templates/v1.5.12/",
    "templates/v1.5.13/",
    "templates/v1.5.14/",
    "templates/v1.5.15/",
    "templates/v1.5.16/",
    "templates/v1.5.17/",
    "templates/v1.5.18/",
    "templates/v1.5.19/",
    "templates/v1.5.20/",
    "templates/v1.5.21/",
    "templates/v1.5.22/",
    "skills/",
    "hooks/",
    "consult_gemini/",
    ".github/",
    "upstream_state.json",
    "AGENTS.md",
    "README.md",
    "README.win.md",
)


def check_allowed_modifications(paths: list[str], *, target_version: str | None = None) -> list[str]:
    """Return any modified paths that violate upstream immutability or allowlist rules."""
    allowed_prefixes = ("agy_patch_win/", f"templates/v{target_version}/") if target_version else ()
    allowed_exact = {"sync_upstream.py", "probe_agy_win.py"} if target_version else set()
    violations: list[str] = []
    for raw_p in paths:
        norm = raw_p.replace("\\", "/").strip()
        if not norm:
            continue
        matched_forbidden = False
        for prefix in FORBIDDEN_UPSTREAM_PREFIXES:
            if (prefix.endswith("/") and norm.startswith(prefix)) or (not prefix.endswith("/") and norm == prefix):
                violations.append(norm)
                matched_forbidden = True
                break
        if matched_forbidden or not target_version:
            continue
        if norm not in allowed_exact and not any(norm.startswith(p) for p in allowed_prefixes):
            violations.append(norm)
    return violations


def _resolve_repo(explicit: pathlib.Path | None) -> pathlib.Path:
    if explicit is not None:
        return explicit.resolve()
    primary = pathlib.Path(r"D:\Agents\Antigravity\agy-neo")
    if (ROOT / ".git").exists():
        return ROOT
    if (primary / ".git").exists():
        return primary
    return ROOT


def _resolve_stock_binary(binary: pathlib.Path, version: str) -> pathlib.Path:
    orig = binary.with_name(f"{binary.name}.v{version}.orig")
    return orig if orig.is_file() else binary


def _is_pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    if os.name == "nt":
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        handle = kernel32.OpenProcess(0x1000, False, pid)
        if not handle:
            return ctypes.get_last_error() == 5
        try:
            code = ctypes.c_uint32(0)
            if not kernel32.GetExitCodeProcess(handle, ctypes.byref(code)):
                return False
            return code.value == 259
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


def _acquire_lock(lock_path: pathlib.Path) -> bool:
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    for _ in range(2):
        try:
            fd = os.open(str(lock_path), os.O_CREAT | os.O_EXCL | os.O_WRONLY)
            try:
                os.write(fd, f"{os.getpid()}\n{time.time()}\n".encode("ascii"))
            finally:
                os.close(fd)
            return True
        except FileExistsError:
            try:
                first_line = lock_path.read_text(encoding="utf-8").splitlines()[0].strip()
                holder_pid = int(first_line)
            except Exception:
                holder_pid = -1
            if _is_pid_alive(holder_pid):
                return False
            try:
                lock_path.unlink(missing_ok=True)
            except OSError:
                return False
    return False


def _load_heal_state(path: pathlib.Path = STATE_PATH) -> dict[str, Any]:
    if not path.is_file():
        return {"attempts": {}}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(data, dict) and isinstance(data.get("attempts"), dict):
            return data
    except Exception:
        pass
    return {"attempts": {}}


def _save_heal_state(state: dict[str, Any], path: pathlib.Path = STATE_PATH) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(state, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def _within_cooldown(state: dict[str, Any], binary_sha: str, cooldown_minutes: int, now: float | None = None) -> bool:
    if cooldown_minutes <= 0:
        return False
    rec = state.get("attempts", {}).get(binary_sha)
    if not isinstance(rec, dict):
        return False
    last_ts = float(rec.get("timestamp", 0.0))
    cur = time.time() if now is None else now
    return (cur - last_ts) < cooldown_minutes * 60.0


def build_heal_prompt(
    *,
    version: str,
    binary_sha: str,
    isolated_binary: pathlib.Path,
    error_text: str,
    diagnostic_markdown: str,
    promo_status: str = "",
) -> str:
    """Construct the structured prompt sent to headless Claude Code inside the isolated worktree."""
    err_section = error_text.strip() or "(No error message captured)"
    promo_note = ""
    if promo_status == "promotable":
        promo_note = (
            f"\n## Template Promotion Required for `--wire`\n"
            f"- Stock prompt templates for `v{version}` match the previous version (`promotable`). To satisfy the `prompt` group during `probe_agy_win.py --wire`, run this command inside the worktree:\n"
            f"  ```powershell\n"
            f"  python -X utf8 -c \"import pathlib; from agy_patch_win.pe import parse_pe; import sync_upstream; raw=pathlib.Path(r'{isolated_binary}').read_bytes(); print(sync_upstream.auto_promote_templates(raw, parse_pe(raw), '{version}', apply=True))\"\n"
            f"  ```\n"
        )
    return f"""You are repairing Windows PE32+ x86-64 binary patch resolution in an isolated Git worktree of `Doubi250/agy-neo`.

## Failure Context
- **Target `antigravity-cli.exe` version**: `v{version}`
- **Stock binary SHA-256**: `{binary_sha}`
- **Isolated clean `.orig` binary path for testing**: `{isolated_binary}`
- **Captured patch failure**:
```text
{err_section}
```

## P2 + P3 Automated Diagnostic Report
{diagnostic_markdown.strip()}
{promo_note}
## Strict Constraints & Workflow
1. Read `AGENTS.md` in this worktree first and follow every convention.
2. **Forbidden files (DO NOT MODIFY)**:
   - Never edit untouched upstream macOS/shared files (`agy_patch/*`, `probe_agy.py`, `capture_prompt.py`, `check_agy_update.py`, `prompt_templates.py`, `statusline.sh`, `title.sh`, `site_shapes.json`, or `templates/v1.5.11`..`v1.5.22`).
   - Only fix Windows x64 code under `agy_patch_win/` (note: if a Go symbol moved packages, extend `agy_patch_win/symbols.py` (`WIN_EXTRA_SYMBOLS` / `OPTIONAL_SYMBOLS`) + `any_of` in `agy_patch_win/registry.py` instead of editing `agy_patch/symbols.py`; prefer keeping `not HAS_ICED_X86` fallback intact), `templates/v{version}/`, or `sync_upstream.py` / `probe_agy_win.py`.
3. **Safety**:
   - ONLY test against the isolated clean binary `{isolated_binary}` (NEVER touch `D:\\ProgramData\\Scoop\\apps\\agy-neo\\current\\antigravity-cli.exe`).
   - Do NOT run `git push`, do NOT switch branches, and do NOT modify `main`. The outer orchestrator handles verification, commit, push, and opening a PR after you finish.
4. **Required verification before you conclude**:
   - `python -X utf8 -m compileall -q agy_patch_win consult_gemini hooks patch_agy.py probe_agy_win.py check_agy_update_win.py sync_upstream.py consult_gemini_mcp.py auto_heal_claude.py`
   - `python -X utf8 probe_agy_win.py --guards-only`
   - `python -X utf8 sync_upstream.py --self-test`
   - `python -X utf8 probe_agy_win.py --wire --binary "{isolated_binary}"`

Diagnose the root cause using the annotated `iced-x86` disassembly and fuzzy `pclntab` candidates above, implement the cleanest minimal fix, run all 4 verification commands, and summarize what you changed and observed.
"""


def build_claude_command(
    claude_exe: str,
    *,
    max_budget_usd: float,
    model: str | None = None,
) -> list[str]:
    """Build the headless `claude` CLI command accepting the prompt via stdin."""
    cmd = [
        claude_exe,
        "-p",
        "--permission-mode",
        "bypassPermissions",
        "--tools",
        "Read,Edit,Write,Glob,Grep,Bash",
        "--strict-mcp-config",
        "--output-format",
        "json",
        "--max-budget-usd",
        f"{max_budget_usd:.2f}",
        "--no-session-persistence",
    ]
    if model:
        cmd.extend(["--model", model])
    return cmd


def _parse_porcelain_paths(status_stdout: str) -> list[str]:
    paths: list[str] = []
    for line in status_stdout.splitlines():
        if not line.strip() or len(line) < 4:
            continue
        payload = line[3:].strip().strip('"')
        if " -> " in payload:
            payload = payload.split(" -> ", 1)[1].strip().strip('"')
        paths.append(payload)
    return paths


def _run_checked(cmd: list[str], *, cwd: pathlib.Path, timeout: int = 120) -> subprocess.CompletedProcess[str]:
    res = subprocess.run(
        cmd,
        cwd=cwd,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        check=False,
    )
    if res.returncode != 0:
        raise RuntimeError(
            f"Command failed (rc={res.returncode}): {' '.join(cmd)}\n"
            f"stdout:\n{res.stdout[-1500:]}\nstderr:\n{res.stderr[-1500:]}"
        )
    return res


def _verify_worktree(wt_dir: pathlib.Path, isolated_bin: pathlib.Path, *, version: str | None = None) -> list[str]:
    status_res = _run_checked(["git", "status", "--porcelain"], cwd=wt_dir, timeout=30)
    changed = _parse_porcelain_paths(status_res.stdout)
    if not changed:
        raise RuntimeError("Headless Claude made no file modifications in the worktree.")
    forbidden = check_allowed_modifications(changed, target_version=version)
    if forbidden:
        raise RuntimeError(f"Disallowed files modified by Claude: {forbidden}")

    _run_checked(
        [
            sys.executable,
            "-X",
            "utf8",
            "-m",
            "compileall",
            "-q",
            "agy_patch_win",
            "consult_gemini",
            "hooks",
            "patch_agy.py",
            "probe_agy_win.py",
            "check_agy_update_win.py",
            "sync_upstream.py",
            "consult_gemini_mcp.py",
            "auto_heal_claude.py",
        ],
        cwd=wt_dir,
        timeout=60,
    )
    _run_checked([sys.executable, "-X", "utf8", "probe_agy_win.py", "--guards-only"], cwd=wt_dir, timeout=60)
    _run_checked([sys.executable, "-X", "utf8", "sync_upstream.py", "--self-test"], cwd=wt_dir, timeout=60)
    _run_checked(
        [sys.executable, "-X", "utf8", "probe_agy_win.py", "--wire", "--binary", str(isolated_bin)],
        cwd=wt_dir,
        timeout=180,
    )
    return changed


def collect_diagnostic_markdown(clean_bin: pathlib.Path) -> tuple[str, str, str]:
    """Run P2+P3 `sync_upstream.inspect_binary` diagnostic collector on `clean_bin`."""
    version = detect_binary_version(clean_bin)
    state = json.loads(UPSTREAM_STATE_PATH.read_text(encoding="utf-8")) if UPSTREAM_STATE_PATH.is_file() else {}
    bi = sync_upstream.inspect_binary(clean_bin, state, apply=False, allow_ahead_of_upstream=True)
    md = sync_upstream.render_markdown_report({"needs_human": bi.get("needs_human", False), "binary": bi})
    promo_status = str((bi.get("promotion") or {}).get("status", ""))
    return version, md, promo_status


def run_self_tests() -> int:
    """Run hermetic unit tests for lockfile, cooldown, forbidden-path guard, and prompt builder."""
    assert check_allowed_modifications(["agy_patch_win/cortex.py", "templates/v1.5.24/README.md"]) == []
    bad = check_allowed_modifications(
        [
            "agy_patch/cortex.py",
            "probe_agy.py",
            "agy_patch_win/pe.py",
            "skills/visual-inspect/SKILL.md",
            ".github/workflows/ci-win64.yml",
            "upstream_state.json",
            "consult_gemini/hub.py",
        ]
    )
    assert bad == [
        "agy_patch/cortex.py",
        "probe_agy.py",
        "skills/visual-inspect/SKILL.md",
        ".github/workflows/ci-win64.yml",
        "upstream_state.json",
        "consult_gemini/hub.py",
    ], bad
    allow_check = check_allowed_modifications(
        [
            "agy_patch_win/cortex.py",
            "templates/v1.5.25/README.md",
            "sync_upstream.py",
            "probe_agy_win.py",
            "templates/v1.5.24/README.md",
            "notes.txt",
        ],
        target_version="1.5.25",
    )
    assert allow_check == ["templates/v1.5.24/README.md", "notes.txt"], allow_check

    assert _is_pid_alive(os.getpid()) is True
    assert _is_pid_alive(999999) is False

    assert _parse_porcelain_paths(" M agy_patch_win/keepalive.py\n?? templates/v1.5.24/README.md\nR  a -> b\n") == [
        "agy_patch_win/keepalive.py",
        "templates/v1.5.24/README.md",
        "b",
    ]

    now = 1_700_000_000.0
    st = {"attempts": {"abc123": {"timestamp": now - 300}}}
    assert _within_cooldown(st, "abc123", 30, now=now) is True
    assert _within_cooldown(st, "abc123", 3, now=now) is False
    assert _within_cooldown(st, "other", 30, now=now) is False

    cmd = build_claude_command("claude.exe", max_budget_usd=2.5, model="sonnet")
    assert (
        "--permission-mode" in cmd
        and "bypassPermissions" in cmd
        and "--tools" in cmd
        and "--strict-mcp-config" in cmd
        and "--model" in cmd
        and "2.50" in cmd
    )

    prompt = build_heal_prompt(
        version="1.5.24",
        binary_sha="deadbeef" * 8,
        isolated_binary=pathlib.Path(r"C:\Temp\antigravity-cli.exe.orig"),
        error_text="RuntimeError: sample",
        diagnostic_markdown="# Report\n```asm\nsub rsp, 20h\n```",
        promo_status="promotable",
    )
    for token in ("v1.5.24", "DO NOT MODIFY", "--wire --binary", "sub rsp, 20h", "auto_promote_templates"):
        assert token in prompt, f"Missing {token!r} in heal prompt"

    with tempfile.TemporaryDirectory(prefix="agy-heal-locktest-") as td:
        lp = pathlib.Path(td) / "test.lock"
        assert _acquire_lock(lp) is True
        assert _acquire_lock(lp) is False
        lp.unlink()
        # Write dead PID lock and verify stale lock recovery
        lp.write_text("999999\n0\n", encoding="utf-8")
        assert _acquire_lock(lp) is True
        lp.unlink()

    print("[OK] auto_heal_claude.py self-tests passed (forbidden-path guard, cooldown, lockfile, cmd & prompt)")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="Auto-heal failed Windows agy-neo patches via headless Claude Code.")
    ap.add_argument("--binary", type=pathlib.Path, help="Path to stock or failed antigravity-cli.exe binary.")
    ap.add_argument("--repo", type=pathlib.Path, help="Primary agy-neo git repository path.")
    ap.add_argument("--error-text", default="", help="Captured patch failure text.")
    ap.add_argument("--error-file", type=pathlib.Path, help="Read captured patch failure text from file.")
    ap.add_argument("--apply-after-verify", action="store_true", help="Apply verified fix to --binary after PR creation.")
    ap.add_argument("--max-budget-usd", type=float, default=2.0, help="Claude --max-budget-usd cap (default: 2.0).")
    ap.add_argument("--timeout", type=int, default=900, help="Claude execution timeout in seconds (default: 900).")
    ap.add_argument("--cooldown-minutes", type=int, default=30, help="Skip re-invoking same binary SHA within N minutes.")
    ap.add_argument("--model", help="Optional Claude model alias/name.")
    ap.add_argument("--force", action="store_true", help="Ignore cooldown check.")
    ap.add_argument("--dry-run", action="store_true", help="Collect P2+P3 diagnostics & write prompt log without invoking Claude.")
    ap.add_argument("--keep-worktree", action="store_true", help="Preserve temporary git worktree for debugging.")
    ap.add_argument("--self-test", action="store_true", help="Run hermetic unit tests and exit.")
    args = ap.parse_args()

    if args.self_test:
        return run_self_tests()

    binary = (args.binary or resolve_default_binary()).resolve()
    if not binary.is_file():
        print(f"[ERR] Binary not found: {binary}", file=sys.stderr)
        return 1

    repo = _resolve_repo(args.repo)
    error_text = args.error_file.read_text(encoding="utf-8", errors="replace") if args.error_file else args.error_text
    version = detect_binary_version(binary)
    clean_bin = _resolve_stock_binary(binary, version)
    bin_sha = sha256_file(clean_bin)

    state = _load_heal_state()
    if not args.force and not args.dry_run and _within_cooldown(state, bin_sha, args.cooldown_minutes):
        print(f"[SKIP] Auto-heal for v{version} ({bin_sha[:12]}) ran within {args.cooldown_minutes}m cooldown; use --force to override.")
        return 0

    if not args.dry_run and not _acquire_lock(LOCK_PATH):
        print(f"[SKIP] Another auto_heal_claude instance holds lock {LOCK_PATH}.")
        return 0

    wt_dir: pathlib.Path | None = None
    tmp_bin_dir: pathlib.Path | None = None
    branch = f"auto/claude-fix-v{version}-{_dt.datetime.now().strftime('%Y%m%d-%H%M%S')}"
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    log_stem = LOG_DIR / f"{_dt.datetime.now().strftime('%Y%m%d-%H%M%S')}-v{version}"

    try:
        _, diag_md, promo_status = collect_diagnostic_markdown(clean_bin)
        tmp_bin_dir = pathlib.Path(tempfile.mkdtemp(prefix=f"agy-heal-bin-{uuid.uuid4().hex[:6]}-"))
        isolated_bin = tmp_bin_dir / f"antigravity-cli.exe.v{version}.orig"

        prompt = build_heal_prompt(
            version=version,
            binary_sha=bin_sha,
            isolated_binary=isolated_bin,
            error_text=error_text,
            diagnostic_markdown=diag_md,
            promo_status=promo_status,
        )
        prompt_path = pathlib.Path(f"{log_stem}.md")
        prompt_path.write_text(prompt, encoding="utf-8")

        claude_exe = shutil.which("claude.exe") or shutil.which("claude")
        if args.dry_run:
            cmd = build_claude_command(claude_exe or "claude", max_budget_usd=args.max_budget_usd, model=args.model)
            print(f"[DRY-RUN] Repo      : {repo}")
            print(f"[DRY-RUN] Target    : {clean_bin} (v{version}, sha256={bin_sha[:16]}...)")
            print(f"[DRY-RUN] Branch    : {branch}")
            print(f"[DRY-RUN] Command   : {' '.join(cmd)}")
            print(f"[DRY-RUN] Prompt    : {len(prompt)} chars -> {prompt_path}")
            return 0

        if not claude_exe:
            raise RuntimeError("`claude` CLI not found on PATH.")
        if not (repo / ".git").exists():
            raise RuntimeError(f"Primary git repo not found at {repo}")

        shutil.copy2(clean_bin, isolated_bin)
        subprocess.run(
            ["git", "-C", str(repo), "fetch", "origin", "main"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
        ref_check = subprocess.run(
            ["git", "-C", str(repo), "rev-parse", "--verify", "origin/main"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
        base_ref = "origin/main" if ref_check.returncode == 0 else "HEAD"

        wt_dir = pathlib.Path(tempfile.gettempdir()) / f"agy-neo-heal-{version}-{uuid.uuid4().hex[:6]}"
        _run_checked(["git", "-C", str(repo), "worktree", "add", "-b", branch, str(wt_dir), base_ref], cwd=repo, timeout=60)

        claude_cmd = build_claude_command(claude_exe, max_budget_usd=args.max_budget_usd, model=args.model)
        claude_res = subprocess.run(
            claude_cmd,
            input=prompt,
            cwd=wt_dir,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=args.timeout,
            check=False,
        )
        json_log = pathlib.Path(f"{log_stem}.json")
        json_log.write_text(
            json.dumps(
                {"returncode": claude_res.returncode, "stdout": claude_res.stdout, "stderr": claude_res.stderr},
                indent=2,
                ensure_ascii=False,
            ),
            encoding="utf-8",
        )
        if claude_res.returncode != 0:
            raise RuntimeError(f"Headless Claude exited with {claude_res.returncode} (see {json_log})")

        changed_files = _verify_worktree(wt_dir, isolated_bin, version=version)

        _run_checked(["git", "add", "--", *changed_files], cwd=wt_dir, timeout=30)
        cached_res = _run_checked(["git", "diff", "--cached", "--name-only"], cwd=wt_dir, timeout=30)
        staged_files = [ln.strip() for ln in cached_res.stdout.splitlines() if ln.strip()]
        staged_violations = check_allowed_modifications(staged_files, target_version=version)
        if staged_violations:
            raise RuntimeError(f"Disallowed staged modifications by Claude: {staged_violations}")
        _run_checked(["git", "commit", "-m", f"fix(win64): auto-heal agy v{version} patches via headless Claude"], cwd=wt_dir, timeout=30)
        _run_checked(["git", "push", "-u", "origin", branch], cwd=wt_dir, timeout=60)

        pr_body_path = tmp_bin_dir / "pr_body.md"
        pr_body_path.write_text(
            "\n".join(
                [
                    f"Automated Windows x64 repair generated by local headless Claude Code for `antigravity-cli.exe` `v{version}` (`{bin_sha[:12]}`).",
                    "",
                    "### Modified Files",
                    *[f"- `{p}`" for p in changed_files],
                    "",
                    "### Independent Verification Gates Passed in Worktree",
                    "- `compileall`",
                    "- `probe_agy_win.py --guards-only`",
                    "- `sync_upstream.py --self-test`",
                    "- `probe_agy_win.py --wire` (stock -> patch -> idempotent -> `--version`/`--help` -> `127.0.0.1` GenerateContent loopback -> exact SHA-256 revert)",
                ]
            ),
            encoding="utf-8",
        )
        pr_res = _run_checked(
            [
                "gh",
                "pr",
                "create",
                "--repo",
                TARGET_GH_REPO,
                "--base",
                "main",
                "--head",
                branch,
                "--title",
                f"fix(win64): auto-heal agy v{version} patches",
                "--body-file",
                str(pr_body_path),
            ],
            cwd=wt_dir,
            timeout=60,
        )
        pr_url = (pr_res.stdout or "").strip().splitlines()[-1]
        print(f"[OK] Auto-heal PR created: {pr_url}")

        if args.apply_after_verify:
            _run_checked(
                [sys.executable, "-X", "utf8", str(wt_dir / "patch_agy.py"), "--apply", "--binary", str(binary)],
                cwd=wt_dir,
                timeout=120,
            )
            print(f"[OK] Applied verified v{version} patches cleanly to {binary}")

        state.setdefault("attempts", {})[bin_sha] = {
            "timestamp": time.time(),
            "version": version,
            "status": "pr_created",
            "branch": branch,
            "pr_url": pr_url,
            "log": str(json_log),
        }
        _save_heal_state(state)
        return 0
    except Exception as exc:
        if not args.dry_run:
            state.setdefault("attempts", {})[bin_sha] = {
                "timestamp": time.time(),
                "version": version,
                "status": "failed",
                "branch": branch,
                "error": str(exc),
            }
            _save_heal_state(state)
        print(f"[ERR] auto_heal_claude failed: {exc}", file=sys.stderr)
        return 1
    finally:
        if not args.dry_run:
            LOCK_PATH.unlink(missing_ok=True)
        if tmp_bin_dir is not None and tmp_bin_dir.exists():
            shutil.rmtree(tmp_bin_dir, ignore_errors=True)
        if wt_dir is not None and wt_dir.exists() and not args.keep_worktree:
            subprocess.run(
                ["git", "-C", str(repo), "worktree", "remove", "--force", str(wt_dir)],
                capture_output=True,
                check=False,
            )
            if wt_dir.exists():
                shutil.rmtree(wt_dir, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
