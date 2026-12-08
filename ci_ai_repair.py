#!/usr/bin/env python3
"""Privacy-hardened GitHub Actions AI repair runner using headless Claude Code."""

from __future__ import annotations

import argparse
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.parse
import uuid
from collections.abc import Iterable, Mapping
from typing import Any

import sync_upstream
from agy_patch_win.ops import detect_binary_version
from agy_patch_win.pe import sha256_file
from auto_heal_claude import _parse_porcelain_paths, check_allowed_modifications

ROOT = pathlib.Path(__file__).resolve().parent
STATE_PATH = ROOT / "upstream_state.json"

STRIPPED_ENV_KEYS: tuple[str, ...] = (
    "GH_TOKEN",
    "GITHUB_TOKEN",
    "GITHUB_API_URL",
    "ACTIONS_RUNTIME_TOKEN",
    "ACTIONS_ID_TOKEN_REQUEST_TOKEN",
)

MODEL_SLOT_ENV_KEYS: tuple[str, ...] = (
    "ANTHROPIC_MODEL",
    "ANTHROPIC_SMALL_FAST_MODEL",
    "ANTHROPIC_DEFAULT_HAIKU_MODEL",
    "ANTHROPIC_DEFAULT_SONNET_MODEL",
    "ANTHROPIC_DEFAULT_OPUS_MODEL",
)

REDACT_ENV_KEYS: tuple[str, ...] = (
    "ANTHROPIC_AUTH_TOKEN",
    "ANTHROPIC_API_KEY",
    "ANTHROPIC_BASE_URL",
    "ANTHROPIC_MODEL",
    "GH_TOKEN",
    "GITHUB_TOKEN",
    "AI_REPAIR_API_KEY",
    "AI_REPAIR_BASE_URL",
    "AI_REPAIR_MODEL",
)


def redact_secrets(
    text: str,
    extra_secrets: Iterable[str] = (),
    *,
    env: Mapping[str, str] | None = None,
) -> str:
    """Replace any configured credentials, URLs, hostnames, or model identifiers with `[REDACTED]`."""
    src_env = os.environ if env is None else env
    tokens: set[str] = set()

    def _add(val: str | None) -> None:
        if not val:
            return
        trimmed = val.strip()
        if len(trimmed) >= 4:
            tokens.add(trimmed)

    for key in REDACT_ENV_KEYS:
        raw_val = src_env.get(key)
        _add(raw_val)
        if key.endswith("BASE_URL") and raw_val:
            parsed = urllib.parse.urlparse(raw_val.strip())
            _add(parsed.hostname)
            _add(parsed.netloc)

    for extra in extra_secrets:
        _add(extra)
        if "://" in extra:
            parsed = urllib.parse.urlparse(extra.strip())
            _add(parsed.hostname)
            _add(parsed.netloc)

    out = text
    for tok in sorted(tokens, key=len, reverse=True):
        out = out.replace(tok, "[REDACTED]")
    return out


def build_claude_child_env(base_env: Mapping[str, str] | None = None) -> dict[str, str]:
    """Create a hardened subprocess environment for headless Claude Code."""
    src = os.environ if base_env is None else base_env
    child = dict(src)
    for key in STRIPPED_ENV_KEYS:
        child.pop(key, None)

    child["CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC"] = "1"
    child["API_TIMEOUT_MS"] = child.get("API_TIMEOUT_MS") or "600000"

    model = (child.get("ANTHROPIC_MODEL") or "").strip()
    if model:
        for slot in MODEL_SLOT_ENV_KEYS:
            if not (child.get(slot) or "").strip():
                child[slot] = model
    return child


def ensure_claude_onboarding_file(home: pathlib.Path | None = None) -> pathlib.Path:
    """Ensure `~/.claude.json` contains `hasCompletedOnboarding: true` so headless `claude -p` never blocks."""
    base_home = pathlib.Path.home() if home is None else home
    cfg_path = base_home / ".claude.json"
    data: dict[str, Any] = {}
    if cfg_path.is_file():
        try:
            loaded = json.loads(cfg_path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                data = loaded
        except Exception:
            data = {}
    if data.get("hasCompletedOnboarding") is not True:
        data["hasCompletedOnboarding"] = True
        cfg_path.parent.mkdir(parents=True, exist_ok=True)
        cfg_path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    return cfg_path


def collect_upstream_diff(
    repo_dir: pathlib.Path,
    base_ref: str = "main",
    head_ref: str = "upstream/main",
    max_chars: int = 24000,
) -> str:
    """Collect bounded `git diff <base_ref>..<head_ref> -- agy_patch/` from the public repo."""
    res = subprocess.run(
        ["git", "-C", str(repo_dir), "diff", f"{base_ref}..{head_ref}", "--", "agy_patch/"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
        check=False,
    )
    if res.returncode != 0:
        return "(Upstream `agy_patch/` diff unavailable)"
    text = (res.stdout or "").strip()
    if not text:
        return "(No `agy_patch/` changes between base and upstream head)"
    if len(text) > max_chars:
        return text[:max_chars] + f"\n... (truncated at {max_chars} chars)"
    return text


def build_ci_repair_prompt(
    *,
    version: str,
    binary_sha: str,
    isolated_binary: pathlib.Path,
    upstream_diff: str,
    diagnostic_markdown: str,
) -> str:
    """Construct a public-repo-only prompt for headless Claude Code inside CI."""
    diff_section = upstream_diff.strip() or "(No upstream agy_patch/ diff)"
    diag_section = diagnostic_markdown.strip() or "(No diagnostics captured)"
    return f"""You are repairing Windows PE32+ x86-64 binary patch resolution for `Doubi250/agy-neo` in an ephemeral CI workspace.

## Failure Context
- **Target `antigravity-cli.exe` version**: `v{version}`
- **Stock binary SHA-256**: `{binary_sha}`
- **Isolated stock binary path for testing**: `{isolated_binary}`

## Upstream `appautomaton/agy-neo` Reference Diff (`agy_patch/`)
```diff
{diff_section}
```

## P2 + P3 Automated Windows Diagnostic Report
{diag_section}

## Strict Constraints & Workflow
1. Read `AGENTS.md` in this workspace first and follow every convention.
2. **Forbidden files (DO NOT MODIFY)**:
   - Never touch `agy_patch/*`, `skills/*`, `hooks/*`, `.github/*`, `upstream_state.json`, `README*`, `AGENTS.md`, `probe_agy.py`, `capture_prompt.py`, `check_agy_update.py`, `prompt_templates.py`, `statusline.sh`, `title.sh`, `site_shapes.json`, or `templates/v1.5.11..v1.5.22`.
   - Only modify `agy_patch_win/` (or `probe_agy_win.py` / `sync_upstream.py` if strictly necessary).
   - Keep `not disasm.HAS_ICED_X86` pure-stdlib fallback paths working identically.
3. **Safety**:
   - ONLY test against `{isolated_binary}`.
   - Do NOT run `git commit`, `git push`, `git checkout`, or `gh`. The CI pipeline handles verification, staging, and opening a review PR.
4. **Required verification before concluding**:
   - `python -X utf8 -m compileall -q agy_patch_win consult_gemini hooks patch_agy.py probe_agy_win.py check_agy_update_win.py sync_upstream.py consult_gemini_mcp.py auto_heal_claude.py ci_ai_repair.py`
   - `python -X utf8 probe_agy_win.py --guards-only`
   - `python -X utf8 sync_upstream.py --self-test`
   - `python -X utf8 probe_agy_win.py --wire --binary "{isolated_binary}"`

Diagnose the failure from the upstream ARM64 reference diff and the annotated x64 disassembly above, implement the cleanest minimal Windows x64 fix, run all 4 verification commands, and summarize what you changed.
"""


def resolve_claude_invocation() -> list[str]:
    """Resolve the Claude CLI invocation prefix, bypassing `.cmd` wrappers on Windows."""
    exe = shutil.which("claude.exe")
    if exe:
        return [exe]
    cmd = shutil.which("claude") or shutil.which("claude.cmd")
    if not cmd:
        return []
    cmd_path = pathlib.Path(cmd)
    if cmd_path.suffix.lower() in {".cmd", ".bat"}:
        for base_dir in (cmd_path.resolve().parent, cmd_path.parent):
            cli_js = base_dir / "node_modules" / "@anthropic-ai" / "claude-code" / "cli.js"
            if cli_js.is_file():
                node_exe = (
                    shutil.which("node.exe")
                    or shutil.which("node")
                    or (str(base_dir / "node.exe") if (base_dir / "node.exe").is_file() else None)
                )
                if node_exe:
                    return [node_exe, os.fspath(cli_js)]
    return [cmd]


def extract_safe_claude_meta(raw_stdout: str) -> str:
    """Extract only safe non-content metadata fields from Claude JSON output."""
    text = (raw_stdout or "").strip()
    if not text:
        return "meta=empty"
    data = None
    for candidate in (text, text.splitlines()[-1].strip()):
        try:
            parsed = json.loads(candidate)
        except Exception:
            continue
        if isinstance(parsed, dict):
            data = parsed
            break
    if data is None:
        return "meta=non_json"
    safe_keys = ("subtype", "is_error", "num_turns", "terminal_reason", "duration_ms")
    parts = [f"{k}={data[k]}" for k in safe_keys if k in data]
    if not parts:
        return "meta=none"
    return redact_secrets(" ".join(parts))


def build_ci_claude_command(claude_cmd_prefix: str | list[str], *, max_budget_usd: float) -> list[str]:
    """Build the non-interactive `claude` CLI command accepting the prompt on stdin."""
    prefix = [claude_cmd_prefix] if isinstance(claude_cmd_prefix, str) else list(claude_cmd_prefix)
    return [
        *prefix,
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


def render_sanitized_pr_body(
    *,
    version: str,
    binary_sha: str,
    upstream_head: str,
    changed_files: list[str],
) -> str:
    """Render a strictly sanitized PR body containing zero AI logs, URLs, model names, or secrets."""
    lines = [
        f"Automated Windows x64 adaptation PR for `antigravity-cli.exe` `v{version}` (`{binary_sha[:12]}`).",
        "",
        f"- **Upstream head**: `{upstream_head[:12]}`",
        "- **Review policy**: Manual review required — AI-generated PRs are never auto-merged.",
        "",
        "### Modified Files",
        *[f"- `{p}`" for p in changed_files],
        "",
        "### Independent Verification Gates Passed in CI",
        "- `python -X utf8 -m compileall -q ...`",
        "- `python -X utf8 probe_agy_win.py --guards-only`",
        "- `python -X utf8 sync_upstream.py --self-test`",
        "- `python -X utf8 auto_heal_claude.py --self-test`",
        "- `python -X utf8 ci_ai_repair.py --self-test`",
        "- `python -X utf8 sync_upstream.py --apply --wire --accept-win64-trial --require-win64-metadata`",
        "",
    ]
    return "\n".join(lines)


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
            redact_secrets(
                f"Command failed (rc={res.returncode}): {' '.join(cmd)}\n"
                f"stdout:\n{res.stdout[-1500:]}\nstderr:\n{res.stderr[-1500:]}"
            )
        )
    return res


def verify_and_finalize(
    repo_dir: pathlib.Path,
    *,
    isolated_bin: pathlib.Path,
    manifest_json: pathlib.Path,
    version: str,
    binary_sha: str,
    upstream_head: str,
    pr_body_out: pathlib.Path | None = None,
) -> list[str]:
    """Independently verify AI edits, update `upstream_state.json`, stage allowed files, and write sanitized PR body."""
    status_res = _run_checked(["git", "status", "--porcelain"], cwd=repo_dir, timeout=30)
    changed = _parse_porcelain_paths(status_res.stdout)
    if not changed:
        raise RuntimeError("Headless Claude made no file modifications.")
    forbidden = check_allowed_modifications(changed, target_version=version)
    if forbidden:
        raise RuntimeError(f"Disallowed files modified by AI: {forbidden}")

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
            "ci_ai_repair.py",
        ],
        cwd=repo_dir,
        timeout=60,
    )
    _run_checked([sys.executable, "-X", "utf8", "probe_agy_win.py", "--guards-only"], cwd=repo_dir, timeout=60)
    _run_checked([sys.executable, "-X", "utf8", "sync_upstream.py", "--self-test"], cwd=repo_dir, timeout=60)
    _run_checked([sys.executable, "-X", "utf8", "auto_heal_claude.py", "--self-test"], cwd=repo_dir, timeout=60)
    _run_checked([sys.executable, "-X", "utf8", "ci_ai_repair.py", "--self-test"], cwd=repo_dir, timeout=60)
    _run_checked(
        [
            sys.executable,
            "-X",
            "utf8",
            "sync_upstream.py",
            "--apply",
            "--wire",
            "--accept-win64-trial",
            "--binary",
            str(isolated_bin),
            "--manifest-json",
            str(manifest_json),
            "--require-win64-metadata",
        ],
        cwd=repo_dir,
        timeout=240,
    )
    _run_checked([sys.executable, "-X", "utf8", "sync_upstream.py", "--self-test"], cwd=repo_dir, timeout=60)

    final_status = _run_checked(["git", "status", "--porcelain"], cwd=repo_dir, timeout=30)
    final_changed = _parse_porcelain_paths(final_status.stdout)
    non_state_changed = [p for p in final_changed if p.replace("\\", "/") != "upstream_state.json"]
    final_forbidden = check_allowed_modifications(non_state_changed, target_version=version)
    if final_forbidden:
        raise RuntimeError(f"Disallowed files present after verification: {final_forbidden}")

    _run_checked(["git", "add", "--", *final_changed], cwd=repo_dir, timeout=30)
    cached_res = _run_checked(["git", "diff", "--cached", "--name-only"], cwd=repo_dir, timeout=30)
    staged = [ln.strip() for ln in cached_res.stdout.splitlines() if ln.strip()]
    staged_non_state = [p for p in staged if p.replace("\\", "/") != "upstream_state.json"]
    staged_forbidden = check_allowed_modifications(staged_non_state, target_version=version)
    if staged_forbidden:
        raise RuntimeError(f"Disallowed staged files: {staged_forbidden}")

    if pr_body_out is not None:
        pr_body_out.parent.mkdir(parents=True, exist_ok=True)
        pr_body_out.write_text(
            render_sanitized_pr_body(
                version=version,
                binary_sha=binary_sha,
                upstream_head=upstream_head,
                changed_files=staged,
            ),
            encoding="utf-8",
        )
    return staged


def run_self_tests() -> int:
    """Run hermetic unit tests for redaction, env hardening, prompt builder, and PR sanitization."""
    fake_env = {
        "ANTHROPIC_AUTH_TOKEN": "sk-dummy-token-987654",
        "ANTHROPIC_BASE_URL": "https://gateway.example.invalid/anthropic/custom",
        "ANTHROPIC_MODEL": "dummy-code-model",
        "GH_TOKEN": "ghp_dummy_token_abcdef",
        "GITHUB_TOKEN": "ghs_dummy_runtime_123456",
        "ACTIONS_RUNTIME_TOKEN": "art_dummy_token",
        "PATH": "/usr/bin",
    }

    redacted = redact_secrets(
        "failed calling https://gateway.example.invalid/anthropic/custom (host gateway.example.invalid) "
        "with sk-dummy-token-987654 and dummy-code-model and ghs_dummy_runtime_123456",
        env=fake_env,
    )
    for leaked in (
        "sk-dummy-token-987654",
        "gateway.example.invalid",
        "dummy-code-model",
        "ghs_dummy_runtime_123456",
    ):
        assert leaked not in redacted, f"Secret leaked in redacted string: {leaked}"
    assert "[REDACTED]" in redacted

    child_env = build_claude_child_env(fake_env)
    for stripped in STRIPPED_ENV_KEYS:
        assert stripped not in child_env, f"{stripped} must be removed from Claude child env"
    assert child_env["CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC"] == "1"
    assert child_env["ANTHROPIC_AUTH_TOKEN"] == "sk-dummy-token-987654"
    for slot in MODEL_SLOT_ENV_KEYS:
        assert child_env[slot] == "dummy-code-model", f"{slot} not mapped"

    with tempfile.TemporaryDirectory(prefix="agy-ci-onboard-") as td:
        hp = pathlib.Path(td)
        cfg = ensure_claude_onboarding_file(hp)
        assert json.loads(cfg.read_text(encoding="utf-8")) == {"hasCompletedOnboarding": True}

    cmd = build_ci_claude_command("claude", max_budget_usd=3.0)
    assert (
        "--permission-mode" in cmd
        and "bypassPermissions" in cmd
        and "--strict-mcp-config" in cmd
        and "--no-session-persistence" in cmd
        and "3.00" in cmd
    )

    prompt = build_ci_repair_prompt(
        version="1.5.26",
        binary_sha="deadbeef" * 8,
        isolated_binary=pathlib.Path(r"C:\Temp\antigravity-cli.exe"),
        upstream_diff="diff --git a/agy_patch/tui_styles.py b/agy_patch/tui_styles.py\n+pass",
        diagnostic_markdown="# Report\n```asm\nmov rax, rcx\n```",
    )
    for tok in ("v1.5.26", "agy_patch/tui_styles.py", "DO NOT MODIFY", "--wire --binary"):
        assert tok in prompt, f"Missing {tok!r} in prompt"

    pr_body = render_sanitized_pr_body(
        version="1.5.26",
        binary_sha="deadbeef" * 8,
        upstream_head="ac23edb8bd23d19f",
        changed_files=["agy_patch_win/statusline_refresh.py", "upstream_state.json"],
    )
    for tok in ("v1.5.26", "deadbeef", "ac23edb8bd23", "agy_patch_win/statusline_refresh.py", "never auto-merged"):
        assert tok in pr_body, f"Missing {tok!r} in PR body"
    for forbidden_tok in ("gateway.example.invalid", "sk-dummy-token-987654", "dummy-code-model"):
        assert forbidden_tok not in pr_body

    with tempfile.TemporaryDirectory() as td:
        tmp = pathlib.Path(td)
        (tmp / "claude.cmd").write_text("@echo off\n", encoding="utf-8")
        (tmp / "node.exe").write_bytes(b"")
        cli_js = tmp / "node_modules" / "@anthropic-ai" / "claude-code" / "cli.js"
        cli_js.parent.mkdir(parents=True, exist_ok=True)
        cli_js.write_text("console.log('ok');\n", encoding="utf-8")
        old_path = os.environ.get("PATH", "")
        try:
            os.environ["PATH"] = td
            inv = resolve_claude_invocation()
        finally:
            os.environ["PATH"] = old_path
        assert len(inv) == 2 and inv[1].endswith("cli.js"), f"Unexpected invocation: {inv}"
        assert build_ci_claude_command(inv, max_budget_usd=5.0)[:2] == inv

    sample_out = json.dumps({
        "subtype": "success",
        "is_error": False,
        "num_turns": 6,
        "terminal_reason": "completed",
        "duration_ms": 1234,
        "result": "SECRET_BODY sk-dummy-token-987654",
        "errors": ["should not appear"],
        "modelUsage": {"dummy-code-model": {"inputTokens": 10}},
    })
    meta = extract_safe_claude_meta(sample_out)
    assert "subtype=success" in meta and "num_turns=6" in meta
    for forbidden in ("SECRET_BODY", "sk-dummy-token-987654", "should not appear", "modelUsage", "dummy-code-model"):
        assert forbidden not in meta

    print("[OK] ci_ai_repair.py self-tests passed (redact_secrets, hardened_env, onboarding, resolve, meta, cmd, prompt, sanitized_pr)")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="Privacy-hardened CI AI repair runner using headless Claude Code.")
    ap.add_argument("--binary", type=pathlib.Path, help="Path to stock Windows antigravity-cli.exe.")
    ap.add_argument("--manifest-json", type=pathlib.Path, help="Path to JSON saved from `check_agy_update_win.py --json`.")
    ap.add_argument("--pr-body-out", type=pathlib.Path, help="Write sanitized PR body Markdown to this path.")
    ap.add_argument("--upstream-base", default="main", help="Base ref for upstream diff (default: main).")
    ap.add_argument("--upstream-head", default="upstream/main", help="Head ref for upstream diff (default: upstream/main).")
    ap.add_argument("--max-budget-usd", type=float, default=5.0, help="Claude --max-budget-usd cap (default: 5.0).")
    ap.add_argument("--timeout", type=int, default=600, help="Claude execution timeout in seconds (default: 600).")
    ap.add_argument("--dry-run", action="store_true", help="Collect sanitized diagnostics and exit without invoking Claude.")
    ap.add_argument("--self-test", action="store_true", help="Run hermetic unit tests and exit.")
    args = ap.parse_args()

    if args.self_test:
        return run_self_tests()

    if args.binary is None or not args.binary.is_file():
        print(f"[ERR] Binary not found: {args.binary}", file=sys.stderr)
        return 1
    if not args.dry_run and (args.manifest_json is None or not args.manifest_json.is_file()):
        print(f"[ERR] Manifest JSON not found: {args.manifest_json}", file=sys.stderr)
        return 1

    binary = args.binary.resolve()
    version = detect_binary_version(binary)
    bin_sha = sha256_file(binary)
    state = json.loads(STATE_PATH.read_text(encoding="utf-8")) if STATE_PATH.is_file() else {}
    bi = sync_upstream.inspect_binary(binary, state, apply=False, allow_ahead_of_upstream=False)
    diag_md = sync_upstream.render_markdown_report({"needs_human": bi.get("needs_human", False), "binary": bi})
    upstream_diff = collect_upstream_diff(ROOT, args.upstream_base, args.upstream_head)

    head_sha_proc = subprocess.run(
        ["git", "-C", str(ROOT), "rev-parse", args.upstream_head],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    upstream_head_sha = (head_sha_proc.stdout or "").strip() or args.upstream_head

    with tempfile.TemporaryDirectory(prefix=f"agy-ci-heal-{uuid.uuid4().hex[:6]}-") as td:
        isolated_bin = pathlib.Path(td) / f"antigravity-cli.exe.v{version}.orig"
        shutil.copy2(binary, isolated_bin)

        prompt = build_ci_repair_prompt(
            version=version,
            binary_sha=bin_sha,
            isolated_binary=isolated_bin,
            upstream_diff=upstream_diff,
            diagnostic_markdown=diag_md,
        )
        if args.dry_run:
            print(f"[DRY-RUN] Target: v{version} ({bin_sha[:12]}), prompt_chars={len(prompt)}")
            return 0

        claude_prefix = resolve_claude_invocation()
        if not claude_prefix:
            print("[ERR] `claude` CLI not found on PATH.", file=sys.stderr)
            return 1

        ensure_claude_onboarding_file()
        child_env = build_claude_child_env()
        claude_cmd = build_ci_claude_command(claude_prefix, max_budget_usd=args.max_budget_usd)

        t0 = time.monotonic()
        res = subprocess.run(
            claude_cmd,
            input=prompt,
            cwd=ROOT,
            env=child_env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=args.timeout,
            check=False,
        )
        elapsed = time.monotonic() - t0
        meta = extract_safe_claude_meta(res.stdout or "")
        # Privacy: never print raw Claude stdout/stderr to CI logs
        print(f"[INFO] Claude process finished (rc={res.returncode}, elapsed={elapsed:.1f}s, {meta})")
        if res.returncode != 0:
            print(f"[ERR] Headless Claude exited with {res.returncode}.", file=sys.stderr)
            return 1

        try:
            staged = verify_and_finalize(
                ROOT,
                isolated_bin=isolated_bin,
                manifest_json=args.manifest_json.resolve(),
                version=version,
                binary_sha=bin_sha,
                upstream_head=upstream_head_sha,
                pr_body_out=args.pr_body_out,
            )
        except Exception as exc:
            print(f"[ERR] Verification failed: {redact_secrets(str(exc))}", file=sys.stderr)
            return 1

    print(f"[OK] Verified & staged {len(staged)} file(s): {', '.join(staged)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
