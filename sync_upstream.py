#!/usr/bin/env python3
"""Deterministic (zero-AI) upstream tracker and Windows x64 auto-adapter for agy-neo-win."""

from __future__ import annotations

import argparse
import ast
import bisect
import hashlib
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from typing import Any

import check_agy_update_win
import probe_agy_win as probe_agy
from agy_patch_win import prompt_templates
from agy_patch_win.disasm import (
    HAS_ICED_X86,
    build_va_to_symbol_map,
    format_annotated_disassembly,
)
from agy_patch_win.ops import detect_binary_version, resolve_default_binary
from agy_patch_win.pe import PEInfo, PESection, parse_pe
from agy_patch_win.registry import GROUP_SPECS, resolve_patch_sites, resolve_site_groups
from agy_patch_win.symbols import all_known_symbols, locate_symbols

ROOT = pathlib.Path(__file__).resolve().parent
STATE_PATH = ROOT / "upstream_state.json"
TEMPLATES_ROOT = ROOT / "templates"
README_PATH = ROOT / "README.win.md"
MIN_SYNC_TEMPLATE_VER = (1, 5, 21)
UPSTREAM_REPO = "appautomaton/agy-neo"
UPSTREAM_BRANCH = "main"
SHA_RE = re.compile(r"[0-9a-f]{40}\Z")
ALLOWED_GIT_STATUSES = frozenset({"added", "modified", "removed", "renamed"})
MAX_GITHUB_COMPARE_FILES = 300


def validate_sha(value: Any) -> str:
    """Ensure a Git commit SHA is a 40-char lowercase hexadecimal string."""
    if not isinstance(value, str) or not SHA_RE.fullmatch(value):
        raise ValueError(f"Invalid commit SHA: {value!r}")
    return value


def validate_state(state: dict[str, Any]) -> None:
    """Validate `upstream_state.json` structural and policy invariants."""
    if not isinstance(state, dict):
        raise ValueError("upstream_state.json must be a JSON object")
    if state.get("upstream_repo") != UPSTREAM_REPO:
        raise ValueError(f"Unexpected upstream_repo: {state.get('upstream_repo')!r}")
    if state.get("upstream_branch", UPSTREAM_BRANCH) != UPSTREAM_BRANCH:
        raise ValueError(f"Unexpected upstream_branch: {state.get('upstream_branch')!r}")
    if state.get("sync_mode", "upstream_first") != "upstream_first":
        raise ValueError(f"Unexpected sync_mode: {state.get('sync_mode')!r} (upstream_first required)")
    validate_sha(state.get("synced_commit"))
    policy = state.get("sync_policy")
    if not isinstance(policy, dict):
        raise ValueError("upstream_state.json missing sync_policy object")
    for key in (
        "direct_sync_files",
        "direct_sync_prefixes",
        "manual_review_prefixes",
        "arch_port_files",
        "ignored_prefixes",
    ):
        rows = policy.get(key, [])
        if not isinstance(rows, list) or any(not isinstance(row, str) or not row for row in rows):
            raise ValueError(f"Malformed sync_policy list: {key}")


def parse_semver(ver: str) -> tuple[int, ...]:
    """Parse dotted numeric version like '1.5.23' into an integer tuple."""
    return tuple(int(p) for p in ver.strip().lstrip("v").split("."))


def _http_headers() -> dict[str, str]:
    headers = {"User-Agent": "agy-neo-win-sync/1.0"}
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return headers


def http_get_bytes(url: str, timeout: float = 20.0, retries: int = 3) -> bytes:
    """Fetch URL bytes via urllib with retries, falling back to curl if TLS EOF occurs."""
    headers = _http_headers()
    last_err: Exception | None = None
    for attempt in range(retries):
        req = urllib.request.Request(url, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return resp.read()
        except (urllib.error.URLError, OSError) as exc:
            last_err = exc
            if attempt + 1 < retries:
                time.sleep(1.0 * (attempt + 1))

    curl = shutil.which("curl.exe") or shutil.which("curl")
    if curl:
        cmd = [curl, "-fsSL", "--retry", "2", "-A", headers["User-Agent"]]
        if "Authorization" in headers:
            cmd.extend(["-H", f"Authorization: {headers['Authorization']}"])
        cmd.append(url)
        res = subprocess.run(cmd, capture_output=True, timeout=int(timeout) + 15, check=False)
        if res.returncode == 0:
            return res.stdout
        raise RuntimeError(f"GET {url} failed via urllib ({last_err}) and curl (rc={res.returncode}): {res.stderr.decode('utf-8', 'replace').strip()}")
    raise RuntimeError(f"GET {url} failed after {retries} attempts: {last_err}")


def http_get_json(url: str, timeout: float = 20.0) -> Any:
    return json.loads(http_get_bytes(url, timeout=timeout).decode("utf-8"))


def _matches_prefix(path: str, entries: list[str]) -> bool:
    for entry in entries:
        if entry.endswith("/"):
            if path.startswith(entry):
                return True
        elif path == entry:
            return True
    return False


def classify_path(path: Any, policy: dict[str, Any]) -> str:
    """Classify an upstream repository path into sync buckets (fail-closed precedence)."""
    if (
        not isinstance(path, str)
        or not path
        or "\\" in path
        or any(ord(c) < 32 for c in path)
        or any(part in {"", ".", ".."} for part in path.split("/"))
    ):
        return "unknown"
    if _matches_prefix(path, policy.get("manual_review_prefixes", [])):
        return "manual_review"
    if path in policy.get("arch_port_files", []):
        return "arch_port_needed"
    if path in policy.get("direct_sync_files", []):
        return "direct_sync"
    for prefix in policy.get("direct_sync_prefixes", []):
        if path.startswith(prefix):
            m = re.match(r"^templates/v(\d+\.\d+\.\d+)/", path)
            if m:
                return "direct_sync" if parse_semver(m.group(1)) >= MIN_SYNC_TEMPLATE_VER else "ignored"
            return "unknown"
    if _matches_prefix(path, policy.get("ignored_prefixes", [])):
        return "ignored"
    return "unknown"


SHARED_UPSTREAM_CONSTANTS: dict[str, set[str]] = {
    "agy_patch/symbols.py": {"TARGET_SYMBOLS", "OPTIONAL_SYMBOLS"},
    "agy_patch/pending.py": {
        "EFFORT_PHRASE",
        "EFFORT_WORDS",
        "ELAPSED_EMPTY_FORMAT",
        "ELAPSED_FORMAT",
        "ELAPSED_LONG_THOUGHT",
        "ELAPSED_STATES",
        "ELLIPSIS",
        "GEMINI_BAND_DARK",
        "GEMINI_BAND_LIGHT",
        "GEMINI_BLUE",
        "GEMINI_PURPLE",
        "GEMINI_ROSE",
        "LABEL_RESERVE",
        "LONG_TURN",
        "PENDING_LIGHT_STEP",
        "PENDING_VERBS",
        "SPINNER_BREATH",
        "SPINNER_STOCK_FRAMES",
        "STAGE_SECONDS",
        "STATUS_RESERVE",
        "SWARM_MARK",
        "TOOL_MARK_FUNCS",
        "TOOL_MARKS",
        "TURN_STAGES",
    },
    "agy_patch/tui_styles.py": {
        "CODE_COMMENT_GRAY",
        "COLOR_SCHEME_MODE",
        "COMMAND_ELBOW",
        "FOCUS_MODE",
    },
    "agy_patch/caves.py": {
        "FUNC_FLAG_ASM",
        "FUNC_FLAG_CAVE",
        "FUNC_FLAG_OFFSET",
        "FUNC_FLAG_TOP_FRAME",
    },
    "agy_patch/thoughts.py": {"THOUGHT_MARK"},
    "agy_patch/cortex.py": {
        "CONTEXT_WINDOW_PRESETS",
        "DEFAULT_AUTO_COMPACT_SPEC",
    },
    "agy_patch/ctx_ui.py": {
        "_BAR_LEN",
        "_BAR_STRIDE",
        "_BAR_STRS",
        "_PATCHED_FOOTER",
        "_PRESETS",
        "_STOCK_FOOTER",
    },
}


def _target_names(node: ast.AST) -> list[str] | None:
    if isinstance(node, ast.Name):
        return [node.id]
    if isinstance(node, (ast.Tuple, ast.List)):
        out: list[str] = []
        for elt in node.elts:
            names = _target_names(elt)
            if names is None:
                return None
            out.extend(names)
        return out
    return None


def _is_shared_constant_stmt(stmt: ast.stmt, shared_names: set[str]) -> bool:
    if not shared_names:
        return False
    if isinstance(stmt, ast.Assign):
        names: list[str] = []
        for tgt in stmt.targets:
            t_names = _target_names(tgt)
            if t_names is None:
                return False
            names.extend(t_names)
        return bool(names) and all(n in shared_names for n in names)
    if isinstance(stmt, ast.AnnAssign):
        t_names = _target_names(stmt.target)
        return bool(t_names) and all(n in shared_names for n in t_names)
    return False


def _strip_docstrings_and_shared(src: str, shared_names: set[str]) -> list[str]:
    tree = ast.parse(src)
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            if (
                node.body
                and isinstance(node.body[0], ast.Expr)
                and isinstance(node.body[0].value, ast.Constant)
                and isinstance(node.body[0].value.value, str)
            ):
                node.body = node.body[1:]
    kept = [stmt for stmt in tree.body if not _is_shared_constant_stmt(stmt, shared_names)]
    return [ast.dump(stmt, include_attributes=False) for stmt in kept]


def is_arch_port_change_inherited(path: str, old_src: str, new_src: str) -> tuple[bool, str]:
    """Return `(True, reason)` if upstream edits only affect comments/docstrings or directly imported constants."""
    shared_names = SHARED_UPSTREAM_CONSTANTS.get(path, set())
    try:
        old_stmts = _strip_docstrings_and_shared(old_src, shared_names)
        new_stmts = _strip_docstrings_and_shared(new_src, shared_names)
    except SyntaxError:
        return False, "syntax error during AST comparison"
    if old_stmts == new_stmts:
        return True, "comments/docstrings or shared constants only (inherited directly by agy_patch_win)"
    return False, "logic or non-shared definitions changed"


SITE_OFFSET_RE = re.compile(r"\s*@\+0x[0-9a-fA-F]+")
HARD_BLOCK_ARCH_FILES: set[str] = {"agy_patch/ops.py"}


def normalize_site_shape_key(key: str) -> str:
    """Strip volatile `@+0x...` instruction offsets from a `site_shapes.json` key."""
    return SITE_OFFSET_RE.sub("", key).strip()


def diff_normalized_site_shape_keys(
    old_shapes: dict[str, Any], new_shapes: dict[str, Any]
) -> tuple[list[str], list[str]]:
    """Return `(added_norm_keys, removed_norm_keys)` between two `site_shapes.json` mappings."""
    old_norm = {normalize_site_shape_key(k) for k in old_shapes}
    new_norm = {normalize_site_shape_key(k) for k in new_shapes}
    return sorted(new_norm - old_norm), sorted(old_norm - new_norm)


def classify_win64_trial_eligibility(
    buckets: dict[str, list[dict[str, str]]],
    *,
    added_groups: list[str],
    removed_groups: list[str],
    added_site_keys: list[str],
    removed_site_keys: list[str],
    shapes_check_ok: bool = True,
) -> tuple[bool, str]:
    """Return `(True, reason)` iff upstream `arch_port_needed` edits are eligible for Windows `--wire` trial."""
    arch_items = buckets.get("arch_port_needed", [])
    if not arch_items:
        return False, "no arch_port_needed changes"
    if buckets.get("manual_review") or buckets.get("unknown"):
        return False, "manual_review or unknown files also changed"
    if added_groups or removed_groups:
        return False, f"PatchGroup set changed (+{added_groups}, -{removed_groups})"
    if not shapes_check_ok:
        return False, "could not verify site_shapes.json semantic diff"
    if added_site_keys or removed_site_keys:
        return False, f"normalized site_shapes.json keys changed (+{len(added_site_keys)}, -{len(removed_site_keys)})"
    for item in arch_items:
        if item.get("status") != "modified":
            return False, f"arch_port_needed file {item.get('path')} has non-modified status {item.get('status')!r}"
        if item.get("path") in HARD_BLOCK_ARCH_FILES:
            return False, f"hard-blocked file {item.get('path')} modified"
    return (
        True,
        "ARM64 resolver-only changes with unchanged PatchGroups and normalized site_shapes keys; eligible for Windows --wire trial",
    )


def parse_upstream_groups(registry_py_text: str) -> list[str]:
    """Extract GroupSpec names from upstream `agy_patch/registry.py`."""
    names: list[str] = []
    try:
        tree = ast.parse(registry_py_text)
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                func_name = getattr(node.func, "id", None) or getattr(node.func, "attr", None)
                if func_name == "GroupSpec":
                    for kw in node.keywords:
                        if kw.arg == "name" and isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str):
                            if kw.value.value not in names:
                                names.append(kw.value.value)
                    if node.args and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str):
                        if node.args[0].value not in names:
                            names.append(node.args[0].value)
    except SyntaxError:
        pass
    if not names:
        for m in re.finditer(r"""name\s*=\s*["']([^"']+)["']""", registry_py_text):
            if m.group(1) not in names:
                names.append(m.group(1))
    return names


def _find_latest_template_dir(templates_root: pathlib.Path) -> tuple[str, pathlib.Path]:
    candidates: list[tuple[tuple[int, ...], str, pathlib.Path]] = []
    if templates_root.is_dir():
        for child in templates_root.iterdir():
            if child.is_dir() and re.fullmatch(r"v\d+\.\d+\.\d+", child.name) and (child / "prompt_overrides.json").is_file():
                ver = child.name[1:]
                candidates.append((parse_semver(ver), ver, child))
    if not candidates:
        raise RuntimeError(f"No reference templates/v*/ directory found in {templates_root}")
    candidates.sort(key=lambda item: item[0])
    _, ver, path = candidates[-1]
    return ver, path


def _update_readme_prompt_versions(readme_path: pathlib.Path, version: str) -> bool:
    if not readme_path.is_file():
        return False
    text = readme_path.read_text(encoding="utf-8")
    tag = f"`v{version}`"
    lines = text.splitlines(keepends=True)
    changed = False
    for idx, line in enumerate(lines):
        if line.startswith("| `prompt` |"):
            if tag in line:
                return False
            updated = re.sub(r"(\([^)]*`v\d+\.\d+\.\d+`)\)", rf"\1, {tag})", line, count=1)
            if updated != line:
                lines[idx] = updated
                changed = True
            break
    if changed:
        readme_path.write_text("".join(lines), encoding="utf-8")
    return changed


def _build_promoted_readme(prev_readme: pathlib.Path, prev_ver: str, new_ver: str) -> str:
    if not prev_readme.is_file():
        return (
            f"# `templates/v{new_ver}/`: `agy` v{new_ver} CLI System Prompt\n\n"
            f"Auto-promoted deterministically from `v{prev_ver}` (identical stock template SHA-256 digests).\n"
        )
    content = prev_readme.read_text(encoding="utf-8")
    return content.replace(f"v{prev_ver}", f"v{new_ver}")


def auto_promote_templates(
    data: bytes | bytearray,
    pe: PEInfo,
    version: str,
    templates_root: pathlib.Path = TEMPLATES_ROOT,
    readme_path: pathlib.Path = README_PATH,
    *,
    apply: bool = False,
) -> dict[str, Any]:
    """Deterministically promote prompt overrides to `v<version>` iff all stock SHA-256 digests match."""
    target_dir = templates_root / f"v{version}"
    if target_dir.is_dir() and (target_dir / "prompt_overrides.json").is_file():
        return {"status": "exists", "version": version, "path": str(target_dir)}

    prev_ver, prev_dir = _find_latest_template_dir(templates_root)
    manifest_path = prev_dir / "prompt_overrides.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    entries = manifest.get("templates", {})
    prev_prompts = prev_dir / "system_prompts"
    if not entries or not prev_prompts.is_dir():
        raise RuntimeError(f"Reference template directory incomplete: {prev_dir}")

    mismatches: list[dict[str, str]] = []
    slot_errors: list[str] = []
    for name, meta in sorted(entries.items()):
        override_file = prev_prompts / name
        if not override_file.is_file():
            slot_errors.append(f"Missing override file {override_file}")
            continue
        desired = override_file.read_bytes().replace(b"\r\n", b"\n")
        try:
            slot = prompt_templates.find_template(data, pe, name)
        except Exception as exc:
            slot_errors.append(f"{name}: {exc}")
            continue
        actual_sha = prompt_templates.stock_digest(slot.content)
        expected_sha = meta.get("stock_sha256", "")
        if actual_sha != expected_sha:
            mismatches.append(
                {"template": name, "expected_sha256": expected_sha, "actual_sha256": actual_sha}
            )
            continue
        try:
            prompt_templates.fill_slot(name, desired.rstrip(b"\n"), len(slot.content))
        except Exception as exc:
            slot_errors.append(str(exc))

    if mismatches or slot_errors:
        return {
            "status": "template_changed",
            "from_version": prev_ver,
            "version": version,
            "mismatches": mismatches,
            "slot_errors": slot_errors,
        }

    if not apply:
        return {
            "status": "promotable",
            "from_version": prev_ver,
            "version": version,
            "templates": sorted(entries),
        }

    target_prompts = target_dir / "system_prompts"
    target_prompts.mkdir(parents=True, exist_ok=True)
    for name in entries:
        shutil.copy2(prev_prompts / name, target_prompts / name)

    new_manifest = dict(manifest)
    if isinstance(new_manifest.get("$comment"), str):
        new_manifest["$comment"] = new_manifest["$comment"].replace(f"v{prev_ver}", f"v{version}")
    (target_dir / "prompt_overrides.json").write_text(
        json.dumps(new_manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    (target_dir / "README.md").write_text(
        _build_promoted_readme(prev_dir / "README.md", prev_ver, version), encoding="utf-8"
    )
    readme_updated = _update_readme_prompt_versions(readme_path, version)
    return {
        "status": "promoted",
        "from_version": prev_ver,
        "version": version,
        "templates": sorted(entries),
        "readme_updated": readme_updated,
        "path": str(target_dir),
    }


def inspect_upstream(state: dict[str, Any], *, apply: bool = False) -> dict[str, Any]:
    """Check `appautomaton/agy-neo` commits since `synced_commit` and classify changes."""
    validate_state(state)
    repo = state["upstream_repo"]
    branch = state.get("upstream_branch", UPSTREAM_BRANCH)
    synced = state["synced_commit"]
    policy = state["sync_policy"]
    known_groups = set(state.get("tracked_groups", [])) | set(state.get("excluded_groups", []))

    head_info = http_get_json(f"https://api.github.com/repos/{repo}/commits/{branch}")
    if not isinstance(head_info, dict):
        raise ValueError("Malformed GitHub commit response")
    head_sha = validate_sha(head_info.get("sha"))
    head_msg = (head_info.get("commit", {}).get("message") or "").splitlines()[0] if isinstance(head_info.get("commit"), dict) else ""
    if head_sha == synced:
        return {
            "status": "up_to_date",
            "synced_commit": synced,
            "head_commit": head_sha,
            "head_message": head_msg,
            "commits_ahead": 0,
            "buckets": {
                "direct_sync": [],
                "auto_inherited": [],
                "manual_review": [],
                "arch_port_needed": [],
                "ignored": [],
                "unknown": [],
            },
            "applied_files": [],
            "new_upstream_groups": [],
            "empty_compare": False,
            "truncated_compare": False,
            "needs_human": False,
        }

    compare = http_get_json(f"https://api.github.com/repos/{repo}/compare/{synced}...{head_sha}")
    if not isinstance(compare, dict):
        raise ValueError("Malformed GitHub compare response")
    files = compare.get("files")
    if not isinstance(files, list):
        raise ValueError("Malformed GitHub compare files list")
    commits = compare.get("commits", [])
    if not isinstance(commits, list):
        raise ValueError("Malformed GitHub compare commits list")

    empty_compare = len(files) == 0
    truncated_compare = len(files) >= MAX_GITHUB_COMPARE_FILES
    buckets: dict[str, list[dict[str, str]]] = {
        "direct_sync": [],
        "auto_inherited": [],
        "manual_review": [],
        "arch_port_needed": [],
        "ignored": [],
        "unknown": [],
    }
    registry_changed = False
    site_shapes_changed = False
    for f in files:
        if not isinstance(f, dict):
            raise ValueError("Malformed GitHub compare file entry")
        fname = f.get("filename")
        status = f.get("status")
        prev_fname = f.get("previous_filename")
        if fname == "agy_patch/registry.py" or prev_fname == "agy_patch/registry.py":
            registry_changed = True
        if fname == "site_shapes.json" or prev_fname == "site_shapes.json":
            site_shapes_changed = True

        cat = classify_path(fname, policy)
        entry: dict[str, str] = {"path": str(fname), "status": str(status)}
        if prev_fname:
            entry["previous_filename"] = str(prev_fname)

        if status not in ALLOWED_GIT_STATUSES:
            cat = "unknown"
            entry["reason"] = f"unexpected file status {status!r}"
        else:
            if cat == "direct_sync" and status == "removed":
                cat = "manual_review"
                entry["reason"] = "removed direct_sync file requires manual review"
            if status == "renamed":
                prev_cat = classify_path(prev_fname, policy)
                if prev_cat in {"manual_review", "arch_port_needed", "unknown"} or (
                    prev_cat == "direct_sync" and cat != "direct_sync"
                ):
                    if cat != "unknown":
                        cat = "manual_review"
                        entry["reason"] = f"renamed from {prev_cat} path ({prev_fname!r})"
            if cat == "arch_port_needed" and status == "modified" and fname in SHARED_UPSTREAM_CONSTANTS:
                try:
                    old_src = http_get_bytes(f"https://raw.githubusercontent.com/{repo}/{synced}/{fname}").decode("utf-8", "replace")
                    new_src = http_get_bytes(f"https://raw.githubusercontent.com/{repo}/{head_sha}/{fname}").decode("utf-8", "replace")
                    inherited, reason = is_arch_port_change_inherited(fname, old_src, new_src)
                    if inherited:
                        cat = "auto_inherited"
                        entry["reason"] = reason
                except Exception:
                    pass
        buckets[cat].append(entry)

    new_groups: list[str] = []
    added_groups: list[str] = []
    removed_groups: list[str] = []
    if registry_changed:
        old_reg_raw = http_get_bytes(f"https://raw.githubusercontent.com/{repo}/{synced}/agy_patch/registry.py").decode(
            "utf-8", "replace"
        )
        reg_raw = http_get_bytes(f"https://raw.githubusercontent.com/{repo}/{head_sha}/agy_patch/registry.py").decode(
            "utf-8", "replace"
        )
        old_group_set = set(parse_upstream_groups(old_reg_raw))
        new_group_list = parse_upstream_groups(reg_raw)
        new_group_set = set(new_group_list)
        added_groups = sorted(new_group_set - old_group_set)
        removed_groups = sorted(old_group_set - new_group_set)
        for grp in new_group_list:
            if grp not in known_groups:
                new_groups.append(grp)

    added_site_keys: list[str] = []
    removed_site_keys: list[str] = []
    shapes_check_ok = True
    if site_shapes_changed and buckets["arch_port_needed"]:
        try:
            old_shapes = json.loads(
                http_get_bytes(f"https://raw.githubusercontent.com/{repo}/{synced}/site_shapes.json").decode("utf-8", "replace")
            )
            new_shapes = json.loads(
                http_get_bytes(f"https://raw.githubusercontent.com/{repo}/{head_sha}/site_shapes.json").decode("utf-8", "replace")
            )
            if not isinstance(old_shapes, dict) or not isinstance(new_shapes, dict):
                raise ValueError("site_shapes.json must be a JSON object")
            added_site_keys, removed_site_keys = diff_normalized_site_shape_keys(old_shapes, new_shapes)
        except Exception:
            shapes_check_ok = False

    if empty_compare or truncated_compare:
        trial_eligible = False
        trial_reason = (
            "compare returned no files for non-matching HEAD"
            if empty_compare
            else f"compare file list reached GitHub API cap ({MAX_GITHUB_COMPARE_FILES})"
        )
    else:
        trial_eligible, trial_reason = classify_win64_trial_eligibility(
            buckets,
            added_groups=added_groups or new_groups,
            removed_groups=removed_groups,
            added_site_keys=added_site_keys,
            removed_site_keys=removed_site_keys,
            shapes_check_ok=shapes_check_ok,
        )

    blocking = bool(
        empty_compare
        or truncated_compare
        or buckets["manual_review"]
        or buckets["arch_port_needed"]
        or buckets["unknown"]
        or new_groups
        or removed_groups
    )

    applied_files: list[str] = []
    if apply and not blocking and not trial_eligible:
        root_resolved = ROOT.resolve()
        for item in buckets["direct_sync"]:
            if item["status"] == "removed":
                continue
            rel = item["path"]
            dest = (ROOT / rel).resolve()
            dest.relative_to(root_resolved)
            raw_bytes = http_get_bytes(f"https://raw.githubusercontent.com/{repo}/{head_sha}/{rel}")
            if not dest.is_file() or dest.read_bytes() != raw_bytes:
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_bytes(raw_bytes)
                applied_files.append(rel)

    if apply and not blocking:
        state["synced_commit"] = head_sha

    status_str = (
        "win64_trial_eligible"
        if trial_eligible
        else ("needs_manual_port" if blocking else ("synced" if apply else "auto_sync_available"))
    )
    ahead_count = compare.get("ahead_by")
    if not isinstance(ahead_count, int) or isinstance(ahead_count, bool) or ahead_count < 0:
        ahead_count = len(commits)
    return {
        "status": status_str,
        "synced_commit": state["synced_commit"],
        "head_commit": head_sha,
        "head_message": head_msg,
        "commits_ahead": ahead_count,
        "commits": [
            {"sha": c["sha"][:8], "message": (c.get("commit", {}).get("message") or "").splitlines()[0]}
            for c in commits[:20]
            if isinstance(c, dict) and isinstance(c.get("sha"), str)
        ],
        "buckets": buckets,
        "applied_files": applied_files,
        "new_upstream_groups": new_groups,
        "added_groups": added_groups,
        "removed_groups": removed_groups,
        "added_site_keys": added_site_keys,
        "removed_site_keys": removed_site_keys,
        "win64_trial_eligible": trial_eligible,
        "win64_trial_reason": trial_reason,
        "empty_compare": empty_compare,
        "truncated_compare": truncated_compare,
        "needs_human": blocking,
    }


def check_upstream_first_gate(
    version: str,
    state: dict[str, Any],
    templates_root: pathlib.Path = TEMPLATES_ROOT,
    *,
    allow_ahead_of_upstream: bool = False,
) -> dict[str, Any] | None:
    """Block adapting newer official binaries until upstream ships them when `sync_mode == 'upstream_first'`."""
    if allow_ahead_of_upstream or state.get("sync_mode", "upstream_first") != "upstream_first":
        return None
    if (templates_root / f"v{version}").is_dir():
        return None
    latest_supported, _ = _find_latest_template_dir(templates_root)
    if parse_semver(version) > parse_semver(latest_supported):
        return {
            "status": "waiting_for_upstream",
            "version": version,
            "latest_supported_version": latest_supported,
            "sync_mode": "upstream_first",
            "needs_human": False,
        }
    return None


def _find_objdump() -> str | None:
    """Locate `objdump` on PATH or standard Windows MinGW/MSYS2/Git/Strawberry locations."""
    found = shutil.which("objdump") or shutil.which("objdump.exe")
    if found:
        return found
    for candidate in (
        pathlib.Path(r"C:\msys64\mingw64\bin\objdump.exe"),
        pathlib.Path(r"C:\msys64\ucrt64\bin\objdump.exe"),
        pathlib.Path(r"C:\Program Files\Git\mingw64\bin\objdump.exe"),
        pathlib.Path(r"C:\Strawberry\c\bin\objdump.exe"),
    ):
        if candidate.is_file():
            return str(candidate)
    return None


def _flatten_group_symbols(spec: Any) -> list[str]:
    """Collect unique symbol keys referenced by a GroupSpec in declaration order."""
    ordered: list[str] = []
    seen: set[str] = set()

    def _add(sym: str) -> None:
        if sym not in seen:
            seen.add(sym)
            ordered.append(sym)

    for sym in getattr(spec, "required", ()):
        _add(sym)
    for group in getattr(spec, "any_of", ()):
        for item in group:
            if isinstance(item, tuple):
                for sym in item:
                    _add(sym)
            elif isinstance(item, str):
                _add(item)
    return ordered


def _missing_group_symbols(spec: Any, funcs: dict[str, tuple[int, int]]) -> list[str]:
    """Return missing `required` symbols plus symbols of unsatisfied `any_of` groups."""
    missing = [s for s in getattr(spec, "required", ()) if s not in funcs]
    for variants in getattr(spec, "any_of", ()):
        satisfied = False
        for alt in variants:
            keys = (alt,) if isinstance(alt, str) else alt
            if all(k in funcs for k in keys):
                satisfied = True
                break
        if not satisfied:
            for alt in variants:
                keys = (alt,) if isinstance(alt, str) else alt
                for k in keys:
                    if k not in funcs and k not in missing:
                        missing.append(k)
    return missing


def _format_hex_preview(raw: bytes | bytearray, s_off: int, e_off: int, va_base: int) -> str:
    chunk = bytes(raw[s_off : min(e_off, s_off + 64)])
    lines = []
    for i in range(0, len(chunk), 16):
        slice_b = chunk[i : i + 16]
        hex_cols = " ".join(f"{b:02x}" for b in slice_b)
        lines.append(f"  {va_base + i:016x}: {hex_cols}")
    if e_off - s_off > len(chunk):
        lines.append(f"  ... ({e_off - s_off} bytes total)")
    return "\n".join(lines) if lines else "  (empty byte range)"


def _find_missing_symbol_candidates(
    sym_map: dict[int, str], missing_keys: list[str], *, limit: int = 5
) -> dict[str, dict[str, Any]]:
    """Rank fuzzy `pclntab` candidate matches for missing required Go symbols."""
    if not sym_map or not missing_keys:
        return {}
    known = all_known_symbols()
    out: dict[str, dict[str, Any]] = {}
    for key in missing_keys[:4]:
        expected = known.get(key, key)
        if "." in expected:
            pkg_part, tail = expected.rsplit(".", 1)
        else:
            pkg_part, tail = "", expected
        pkg_tokens = [tok.lower() for tok in pkg_part.split("/") if len(tok) >= 4]
        tail_lower = tail.lower()
        suffix = f".{tail}"

        scored: list[tuple[tuple[int, int, int, str], int, str]] = []
        for va, full_name in sym_map.items():
            full_lower = full_name.lower()
            if full_name.endswith(suffix):
                prio = 0
            elif tail_lower in full_lower:
                prio = 1
            else:
                continue
            token_hits = sum(1 for tok in pkg_tokens if tok in full_lower)
            scored.append(((prio, -token_hits, len(full_name), full_name), va, full_name))

        scored.sort(key=lambda item: item[0])
        out[key] = {
            "expected": expected,
            "candidates": [{"va": hex(va), "symbol": name} for _, va, name in scored[:limit]],
        }
    return out


def disassemble_failed_groups(
    binary: pathlib.Path | None,
    raw: bytes | bytearray,
    pe: PEInfo,
    funcs: dict[str, tuple[int, int]],
    failed_groups: dict[str, str],
    *,
    max_groups: int = 3,
    max_symbols_per_group: int = 2,
    max_lines: int = 50,
    objdump_path: str | None = None,
    prefer_iced: bool = True,
) -> list[dict[str, Any]]:
    """Extract bounded Intel x86-64 disassembly (iced-x86 annotated -> objdump -> hex) for failing groups."""
    use_iced = bool(prefer_iced and HAS_ICED_X86)
    spec_map = {s.name: s for s in GROUP_SPECS}
    needs_sym_map = use_iced or any(
        spec_map.get(grp) is not None and bool(_missing_group_symbols(spec_map[grp], funcs))
        for grp in list(failed_groups)[:max_groups]
    )
    sym_map = build_va_to_symbol_map(raw, pe) if (needs_sym_map and pe.nfunc > 0) else {}
    sorted_vas = sorted(sym_map) if sym_map else []
    od = objdump_path if objdump_path is not None else _find_objdump()
    diagnostics: list[dict[str, Any]] = []

    for grp, err in list(failed_groups.items())[:max_groups]:
        spec = spec_map.get(grp)
        all_syms = _flatten_group_symbols(spec) if spec is not None else []
        missing = _missing_group_symbols(spec, funcs) if spec is not None else []
        missing_candidates = _find_missing_symbol_candidates(sym_map, missing) if missing and sym_map else {}
        present = [s for s in all_syms if s in funcs]
        err_lower = err.lower()
        prioritized = sorted(present, key=lambda s: (0 if s.lower() in err_lower else 1))
        chosen: list[tuple[str, int, int]] = [(s, funcs[s][0], funcs[s][1]) for s in prioritized[:max_symbols_per_group]]

        cand_lines_cap = max_lines
        if use_iced and not chosen and missing_candidates:
            cand_lines_cap = min(max_lines, 30)
            for info in missing_candidates.values():
                for cand in info.get("candidates", [])[:1]:
                    cand_va = int(cand["va"], 16)
                    cand_off = pe.try_va_to_off(cand_va)
                    if cand_off is None:
                        continue
                    idx_next = bisect.bisect_right(sorted_vas, cand_va)
                    next_va = sorted_vas[idx_next] if idx_next < len(sorted_vas) else (cand_va + 0x100)
                    cand_size = max(16, min(0x200, next_va - cand_va))
                    chosen.append((f"(candidate) {cand['symbol']}", cand_off, cand_off + cand_size))
                if chosen:
                    break

        sym_entries: list[dict[str, Any]] = []
        for sym_name, s_off, e_off in chosen:
            va_s, va_e = pe.off_to_va(s_off), pe.off_to_va(e_off)
            tool = "hex_fallback"
            snippet = ""
            if use_iced:
                try:
                    snippet = format_annotated_disassembly(
                        raw, pe, (s_off, e_off), max_lines=cand_lines_cap, sym_map=sym_map
                    )
                    tool = "iced-x86"
                except Exception:
                    snippet = ""
            if not snippet and od and binary is not None and binary.is_file():
                res = subprocess.run(
                    [
                        od,
                        "-d",
                        "-M",
                        "intel",
                        f"--start-address={hex(va_s)}",
                        f"--stop-address={hex(va_e)}",
                        str(binary),
                    ],
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=25,
                    check=False,
                )
                if res.returncode == 0 and res.stdout:
                    raw_lines = res.stdout.splitlines()
                    start_idx = 0
                    for idx, ln in enumerate(raw_lines):
                        if ln.startswith("Disassembly of section"):
                            start_idx = idx + 1
                            break
                    inst_lines = [ln for ln in raw_lines[start_idx:] if ln.strip()]
                    if inst_lines:
                        if len(inst_lines) > cand_lines_cap:
                            shown = inst_lines[:cand_lines_cap] + [
                                f"... ({len(inst_lines) - cand_lines_cap} more lines truncated)"
                            ]
                        else:
                            shown = inst_lines
                        snippet = "\n".join(shown)
                        tool = "objdump"
            if not snippet:
                snippet = _format_hex_preview(raw, s_off, e_off, va_s)
            sym_entries.append(
                {
                    "symbol": sym_name,
                    "va_start": hex(va_s),
                    "va_end": hex(va_e),
                    "size": e_off - s_off,
                    "tool": tool,
                    "snippet": snippet,
                }
            )

        diagnostics.append(
            {
                "group": grp,
                "tier": spec.tier if spec is not None else "unknown",
                "error": err,
                "missing_symbols": missing,
                "missing_candidates": missing_candidates,
                "symbols": sym_entries,
            }
        )
    return diagnostics


def validate_verified_win64_state(state: dict[str, Any]) -> None:
    """Validate `latest_verified_win64` schema and consistency with `latest_verified_agy_version`."""
    meta = state.get("latest_verified_win64")
    if not isinstance(meta, dict):
        raise AssertionError("upstream_state.json missing latest_verified_win64 object")
    ver = str(meta.get("version") or "")
    build = str(meta.get("build") or "")
    url = str(meta.get("url") or "")
    sha512 = str(meta.get("sha512") or "")
    expected_ver = str(state.get("latest_verified_agy_version") or "")
    if not ver or ver != expected_ver:
        raise AssertionError(
            f"latest_verified_win64.version ({ver!r}) != latest_verified_agy_version ({expected_ver!r})"
        )
    if not build.isdigit():
        raise AssertionError(f"latest_verified_win64.build must be numeric: {build!r}")
    if f"antigravity-cli/{ver}-{build}/" not in url:
        raise AssertionError(f"latest_verified_win64.url does not match version/build: {url!r}")
    if not re.fullmatch(r"[0-9a-f]{128}", sha512):
        raise AssertionError(f"latest_verified_win64.sha512 must be 128 lowercase hex chars: {sha512!r}")


def resolve_verified_win64_metadata(
    version: str,
    raw: bytes | bytearray,
    manifest_info: dict[str, Any] | None = None,
) -> dict[str, str] | None:
    """Resolve and verify official Windows x64 download metadata matching `raw` and `version`."""
    actual_sha512 = hashlib.sha512(raw).hexdigest().lower()
    if manifest_info is None:
        try:
            manifest_info = check_agy_update_win.fetch_manifest()
        except (OSError, urllib.error.URLError, RuntimeError, ValueError, json.JSONDecodeError):
            return None
    if not isinstance(manifest_info, dict):
        return None
    m_ver = str(manifest_info.get("version") or manifest_info.get("latest_version") or "").strip()
    m_url = str(manifest_info.get("url") or "").strip()
    m_build = str(manifest_info.get("build") or "").strip()
    if not m_build and m_url:
        m = check_agy_update_win.VERSION_RE.search(m_url)
        if m:
            m_build = m.group(2)
    m_sha512 = str(manifest_info.get("sha512") or "").strip().lower()
    if m_ver != version:
        return None
    if not m_build.isdigit():
        return None
    if f"antigravity-cli/{version}-{m_build}/" not in m_url:
        return None
    if not re.fullmatch(r"[0-9a-f]{128}", m_sha512) or m_sha512 != actual_sha512:
        return None
    return {
        "version": version,
        "build": m_build,
        "url": m_url,
        "sha512": m_sha512,
    }


def inspect_binary(
    binary: pathlib.Path,
    state: dict[str, Any],
    *,
    apply: bool = False,
    allow_ahead_of_upstream: bool = False,
    wire: bool = False,
    manifest_info: dict[str, Any] | None = None,
    require_win64_metadata: bool = False,
) -> dict[str, Any]:
    """Check binary compatibility, auto-promote identical prompt templates, and verify x64 resolution."""
    if not binary.is_file():
        return {"status": "missing", "binary": str(binary), "needs_human": True, "error": f"Binary not found: {binary}"}

    version = detect_binary_version(binary)
    gated = check_upstream_first_gate(
        version, state, TEMPLATES_ROOT, allow_ahead_of_upstream=allow_ahead_of_upstream
    )
    if gated is not None:
        return {**gated, "binary": str(binary)}

    raw = binary.read_bytes()
    pe = parse_pe(raw)
    promo = auto_promote_templates(raw, pe, version, TEMPLATES_ROOT, README_PATH, apply=apply)
    if promo["status"] == "template_changed":
        return {
            "status": "template_changed",
            "binary": str(binary),
            "version": version,
            "promotion": promo,
            "needs_human": True,
        }

    if promo["status"] == "promotable" and not apply:
        funcs = locate_symbols(raw, pe)
        groups = resolve_site_groups(raw, version, strict=True, pe=pe, funcs=funcs)
        failed = {
            name: f"{type(res).__name__}: {res}"
            for name, res in groups.items()
            if name != "prompt" and isinstance(res, Exception)
        }
        site_count = sum(len(res) for name, res in groups.items() if name != "prompt" and not isinstance(res, Exception))
        out: dict[str, Any] = {
            "status": "promotable" if not failed else "resolver_failed",
            "binary": str(binary),
            "version": version,
            "promotion": promo,
            "non_prompt_sites": site_count,
            "failed_groups": failed,
            "needs_human": bool(failed),
        }
        if failed:
            out["diagnostics"] = disassemble_failed_groups(binary, raw, pe, funcs, failed)
        return out

    try:
        sites = resolve_patch_sites(raw, version, strict=True)
        win64_warning: str | None = None
        if apply:
            probe_agy.probe_binary(binary, in_place=False, wire=wire)
            state["latest_verified_agy_version"] = version
            win64_meta = resolve_verified_win64_metadata(version, raw, manifest_info=manifest_info)
            if win64_meta is not None:
                state["latest_verified_win64"] = win64_meta
            elif (state.get("latest_verified_win64") or {}).get("version") != version:
                win64_warning = (
                    f"Verified v{version}, but official Windows x64 manifest metadata could not be matched/verified; "
                    "keeping previous latest_verified_win64 so Scoop release gate stays on the last verified version."
                )
        out_res: dict[str, Any] = {
            "status": "verified",
            "binary": str(binary),
            "version": version,
            "promotion": promo,
            "site_count": len(sites),
            "needs_human": bool(win64_warning and require_win64_metadata),
        }
        if win64_warning:
            out_res["win64_metadata_warning"] = win64_warning
        return out_res
    except Exception as exc:
        funcs = locate_symbols(raw, pe)
        groups = resolve_site_groups(raw, version, strict=True, pe=pe, funcs=funcs)
        failed = {
            name: f"{type(res).__name__}: {res}" for name, res in groups.items() if isinstance(res, Exception)
        }
        return {
            "status": "resolver_failed",
            "binary": str(binary),
            "version": version,
            "promotion": promo,
            "error": f"{type(exc).__name__}: {exc}",
            "failed_groups": failed,
            "diagnostics": disassemble_failed_groups(binary, raw, pe, funcs, failed),
            "needs_human": True,
        }


def render_markdown_report(result: dict[str, Any]) -> str:
    """Format a concise Markdown report for GitHub Actions PRs/Issues or local review."""
    lines = ["# agy-neo (Windows x64) Sync & Auto-Adaptation Report", ""]
    lines.append(f"- **Needs human / AI porting**: `{result['needs_human']}`")
    up = result.get("upstream")
    if up:
        lines.append("")
        lines.append("## Upstream (`appautomaton/agy-neo`)")
        lines.append(f"- **Status**: `{up['status']}`")
        lines.append(f"- **Synced commit**: `{up['synced_commit'][:12]}`")
        lines.append(f"- **Upstream HEAD**: `{up['head_commit'][:12]}` (`{up['head_message']}`)")
        if up.get("applied_files"):
            lines.append(f"- **Auto-synced files**: {', '.join(f'`{p}`' for p in up['applied_files'])}")
        if up.get("new_upstream_groups"):
            lines.append(f"- **New upstream PatchGroups**: {', '.join(f'`{g}`' for g in up['new_upstream_groups'])}")
        if up.get("removed_groups"):
            lines.append(f"- **Removed upstream PatchGroups**: {', '.join(f'`{g}`' for g in up['removed_groups'])}")
        if up.get("added_site_keys"):
            lines.append(f"- **Added normalized `site_shapes.json` keys**: {', '.join(f'`{k}`' for k in up['added_site_keys'])}")
        if up.get("removed_site_keys"):
            lines.append(f"- **Removed normalized `site_shapes.json` keys**: {', '.join(f'`{k}`' for k in up['removed_site_keys'])}")
        if up.get("empty_compare"):
            lines.append("- **Compare fail-closed**: GitHub compare returned 0 files for a different HEAD commit; manual review required.")
        if up.get("truncated_compare"):
            lines.append(f"- **Compare fail-closed**: GitHub compare file list hit API cap ({MAX_GITHUB_COMPARE_FILES}); manual review required.")
        if up.get("win64_trial_eligible"):
            lines.append(f"- **Windows `--wire` trial eligibility**: `True` ({up.get('win64_trial_reason', '')})")
        for bucket in ("auto_inherited", "arch_port_needed", "manual_review", "unknown"):
            items = up.get("buckets", {}).get(bucket, [])
            if items:
                lines.append(f"- **{bucket}**: " + ", ".join(f"`{i['path']}` ({i['status']})" for i in items))

    bi = result.get("binary")
    if bi:
        lines.append("")
        lines.append("## Official Windows Binary")
        lines.append(f"- **Version**: `v{bi.get('version', 'unknown')}`")
        lines.append(f"- **Status**: `{bi['status']}`")
        if bi["status"] == "waiting_for_upstream":
            lines.append(
                f"- **Policy**: `upstream_first` — official binary `v{bi['version']}` is ahead of latest upstream-tracked `v{bi['latest_supported_version']}`; waiting for `appautomaton/agy-neo` update."
            )
        promo = bi.get("promotion")
        if promo:
            lines.append(f"- **Templates**: `{promo['status']}`")
            for mm in promo.get("mismatches", []):
                lines.append(
                    f"  - `{mm['template']}` SHA-256 changed: expected `{mm['expected_sha256'][:12]}...`, got `{mm['actual_sha256'][:12]}...`"
                )
            for se in promo.get("slot_errors", []):
                lines.append(f"  - Slot error: `{se}`")
        if bi.get("failed_groups"):
            for grp, err in bi["failed_groups"].items():
                lines.append(f"  - Failed group `{grp}`: `{err}`")
        elif bi.get("site_count") is not None:
            lines.append(f"- **Verified sites**: `{bi['site_count']}`")
        if bi.get("win64_metadata_warning"):
            lines.append(f"- **Warning**: {bi['win64_metadata_warning']}")
        diagnostics = bi.get("diagnostics") or []
        if diagnostics:
            lines.append("")
            lines.append("### Failure Disassembly Diagnostics")
            diag_budget = 20000
            diag_used = 0
            for diag in diagnostics:
                block_lines = [
                    "<details>",
                    f"<summary><code>{diag['group']}</code> [{diag['tier']}]: {diag['error']}</summary>",
                    "",
                ]
                if diag.get("missing_symbols"):
                    missing_str = ", ".join(f"`{s}`" for s in diag["missing_symbols"])
                    block_lines.append(f"- Missing required symbols: {missing_str}")
                for mkey, minfo in (diag.get("missing_candidates") or {}).items():
                    block_lines.append(f"- Fuzzy `pclntab` candidates for `{mkey}` (expected `{minfo['expected']}`):")
                    cands = minfo.get("candidates") or []
                    if cands:
                        for c in cands:
                            block_lines.append(f"  - `{c['va']}` `{c['symbol']}`")
                    else:
                        block_lines.append("  - _(no fuzzy pclntab matches)_")
                for sym in diag.get("symbols", []):
                    block_lines.append(
                        f"- `{sym['symbol']}` (`{sym['va_start']}..{sym['va_end']}`, {sym['size']}B via `{sym['tool']}`)"
                    )
                    block_lines.append("")
                    block_lines.append("```asm")
                    block_lines.append(sym["snippet"])
                    block_lines.append("```")
                block_lines.append("</details>")
                block_text = "\n".join(block_lines)
                if diag_used + len(block_text) > diag_budget:
                    lines.append("_Additional failure disassembly omitted to stay within GitHub Issue size limits._")
                    break
                lines.extend(block_lines)
                diag_used += len(block_text)
    lines.append("")
    return "\n".join(lines)


def run_self_tests() -> int:
    """Run hermetic unit tests for path classification, group parsing, security hardening, and template promotion."""
    from unittest.mock import patch

    state = json.loads(STATE_PATH.read_text(encoding="utf-8"))
    validate_state(state)
    policy = state["sync_policy"]

    assert classify_path("agy-neo.conf", policy) == "direct_sync"
    assert classify_path("templates/v1.6.4/prompt_overrides.json", policy) == "direct_sync"
    assert classify_path("templates/v1.5.12/prompt_overrides.json", policy) == "ignored"
    assert classify_path("agy_patch/keepalive.py", policy) == "arch_port_needed"
    assert classify_path("agy_patch/ctx_ui.py", policy) == "arch_port_needed"
    assert classify_path("skills/audio-inspect/SKILL.md", policy) == "manual_review"
    assert classify_path("statusline.sh", policy) == "ignored"
    assert classify_path("agy_patch/tui_styles.py", policy) == "arch_port_needed"
    assert classify_path("brand_new_feature.py", policy) == "unknown"
    assert classify_path("../escape.conf", policy) == "unknown"
    assert classify_path("agy_patch\\ctx_ui.py", policy) == "unknown"
    assert classify_path("agy-neo.conf\x00", policy) == "unknown"

    sample_reg = '''
GROUP_SPECS = (
    GroupSpec(name="context-window"),
    GroupSpec(name="cache-keepalive"),
    GroupSpec(name="brand-new-hook"),
)
'''
    parsed_groups = parse_upstream_groups(sample_reg)
    assert parsed_groups == ["context-window", "cache-keepalive", "brand-new-hook"], parsed_groups

    with tempfile.TemporaryDirectory(prefix="agy-sync-test-") as td:
        td_path = pathlib.Path(td)
        t_root = td_path / "templates"
        v22 = t_root / "v1.5.22" / "system_prompts"
        v22.mkdir(parents=True)
        (v22 / "artifacts.tmpl").write_text("", encoding="utf-8")
        (v22 / "communication_style.tmpl").write_text("short", encoding="utf-8")

        stock_art = b"Original artifacts text >= 12 bytes"
        stock_comm = b"Original communication_style text"
        manifest = {
            "$comment": "The templates we change in agy v1.5.22.",
            "templates": {
                "artifacts.tmpl": {"reason": "blank", "stock_sha256": prompt_templates.stock_digest(stock_art)},
                "communication_style.tmpl": {"reason": "compact", "stock_sha256": prompt_templates.stock_digest(stock_comm)},
            },
        }
        (t_root / "v1.5.22" / "prompt_overrides.json").write_text(json.dumps(manifest), encoding="utf-8")
        (t_root / "v1.5.22" / "README.md").write_text("# v1.5.22", encoding="utf-8")
        readme_copy = td_path / "README.md"
        readme_copy.write_text("| `prompt` | Overrides (`v1.5.21`, `v1.5.22`) |\n", encoding="utf-8")

        # Construct minimal in-memory .rdata mapping for prompt_templates.find_template
        buf = bytearray(0x2000)
        base_va = 0x140001000
        pe_stub = PEInfo(
            image_base=0x140000000,
            opt_off=0,
            cert_dir_off=0,
            cert_dir_size=0,
            checksum_off=0,
            sections={},
            section_list=(PESection(".rdata", base_va, 0x2000, 0, 0x2000),),
            pclntab_off=0,
            pclntab_va=0,
            nfunc=0,
            text_va=0,
            funcname_base=0,
            functab_base=0,
            noptrbss_lo=0,
            noptrbss_hi=0,
            types_va=0,
            etypes_va=0,
        )
        pos = 0x100
        for tmpl_name, tmpl_bytes in [("artifacts.tmpl", stock_art), ("communication_style.tmpl", stock_comm)]:
            path_bytes = prompt_templates.TEMPLATE_DIR + tmpl_name.encode()
            name_off = pos
            buf[name_off : name_off + len(path_bytes)] = path_bytes
            pos += len(path_bytes) + 16
            data_off = pos
            buf[data_off : data_off + len(tmpl_bytes)] = tmpl_bytes
            pos += len(tmpl_bytes) + 16
            rec_off = pos
            buf[rec_off : rec_off + 32] = (
                base_va + name_off
            ).to_bytes(8, "little") + len(path_bytes).to_bytes(8, "little") + (
                base_va + data_off
            ).to_bytes(8, "little") + len(tmpl_bytes).to_bytes(8, "little")
            pos += 48

        res_promo = auto_promote_templates(buf, pe_stub, "1.5.99", t_root, readme_copy, apply=True)
        assert res_promo["status"] == "promoted", res_promo
        assert (t_root / "v1.5.99" / "prompt_overrides.json").is_file()
        assert "`v1.5.99`" in readme_copy.read_text(encoding="utf-8")

        # Now mutate stock_art in memory and verify mismatch rejection
        art_pos = bytes(buf).find(stock_art)
        buf[art_pos] = ord("X")
        res_mismatch = auto_promote_templates(buf, pe_stub, "1.6.0", t_root, readme_copy, apply=True)
        assert res_mismatch["status"] == "template_changed", res_mismatch
        assert res_mismatch["mismatches"][0]["template"] == "artifacts.tmpl"

        # Verify upstream_first gate blocks adapting versions ahead of upstream templates
        gate_hit = check_upstream_first_gate("1.6.1", {"sync_mode": "upstream_first"}, t_root)
        assert gate_hit is not None and gate_hit["status"] == "waiting_for_upstream" and not gate_hit["needs_human"]
        assert check_upstream_first_gate("1.5.99", {"sync_mode": "upstream_first"}, t_root) is None
        assert check_upstream_first_gate("1.6.1", {"sync_mode": "upstream_first"}, t_root, allow_ahead_of_upstream=True) is None

        # Test failure disassembly diagnostic extraction + markdown rendering
        diag_ok = disassemble_failed_groups(
            None,
            buf,
            pe_stub,
            {"isMonitorEnabledCore": (0x100, 0x130)},
            {"tool-monitors": "isMonitorEnabledCore: simulated failure"},
            objdump_path="",
            prefer_iced=False,
        )
        assert len(diag_ok) == 1 and diag_ok[0]["tier"] == "core"
        sym0 = diag_ok[0]["symbols"][0]
        assert sym0["tool"] == "hex_fallback" and sym0["va_start"] == hex(base_va + 0x100), sym0

        if HAS_ICED_X86:
            rdata_sec = PESection(".rdata", base_va, 0x1000, 0, 0x1000)
            text_sec = PESection(".text", base_va + 0x1000, 0x1000, 0x1000, 0x1000)
            pe_iced = PEInfo(
                image_base=0x140000000,
                opt_off=0,
                cert_dir_off=0,
                cert_dir_size=0,
                checksum_off=0,
                sections={".rdata": rdata_sec, ".text": text_sec},
                section_list=(rdata_sec, text_sec),
                pclntab_off=0,
                pclntab_va=0,
                nfunc=0,
                text_va=text_sec.va,
                funcname_base=0,
                functab_base=0,
                noptrbss_lo=0,
                noptrbss_hi=0,
                types_va=0,
                etypes_va=0,
            )
            sample_code = bytes.fromhex("4883ec20488d05") + (-0x100B).to_bytes(4, "little", signed=True) + b"\xc3"
            buf[0x1100 : 0x1100 + len(sample_code)] = sample_code
            iced_diag = disassemble_failed_groups(
                None,
                buf,
                pe_iced,
                {"isMonitorEnabledCore": (0x1100, 0x1100 + len(sample_code))},
                {"tool-monitors": "isMonitorEnabledCore: simulated"},
            )
            assert iced_diag[0]["symbols"][0]["tool"] == "iced-x86"
            assert "sub rsp,20h" in iced_diag[0]["symbols"][0]["snippet"]
            assert "rdata=" in iced_diag[0]["symbols"][0]["snippet"]

        diag_missing = disassemble_failed_groups(
            None,
            buf,
            pe_stub,
            {},
            {"tool-monitors": "isMonitorEnabledCore: missing"},
            objdump_path="",
        )
        assert "isMonitorEnabledCore" in diag_missing[0]["missing_symbols"], diag_missing

        cand_map = _find_missing_symbol_candidates(
            {
                0x1428141A0: "google3/gdm/security/agi_control/agent_monitoring/monitors/go/core/core.IsMonitorEnabled",
                0x142814280: "google3/gdm/security/agi_control/agent_monitoring/monitors/go/core/core.isMonitorEnabled",
                0x143B83A00: "google3/third_party/jetski/language_server/language_server.(*Server).isConversationMemoryMonitorEnabled",
            },
            ["isMonitorEnabledCore"],
        )
        top_cand = cand_map["isMonitorEnabledCore"]["candidates"][0]["symbol"]
        assert top_cand.endswith("core/core.isMonitorEnabled"), cand_map

        md_diag = render_markdown_report(
            {
                "needs_human": True,
                "binary": {
                    "version": "1.6.4",
                    "status": "resolver_failed",
                    "failed_groups": {"tool-monitors": "isMonitorEnabledCore: simulated failure"},
                    "diagnostics": diag_ok,
                },
            }
        )
        for token in ("Failure Disassembly Diagnostics", "<details>", "```asm", "isMonitorEnabledCore"):
            assert token in md_diag, f"Missing {token!r} in rendered diagnostic markdown"

    # Verify AST inheritance classifier for shared constants vs non-shared/logic changes
    old_p = '"""Old doc."""\nGEMINI_BLUE, GEMINI_PURPLE, GEMINI_ROSE = 1, 2, 3\nGAP_LEAF_ROOM = 16\ndef helper():\n    """Doc"""\n    return 1\n'
    new_shared = '"""New doc."""\nGEMINI_BLUE, GEMINI_PURPLE, GEMINI_ROSE = 4, 5, 6\nGAP_LEAF_ROOM = 16\ndef helper():\n    # comment\n    return 1\n'
    ok_shared, _ = is_arch_port_change_inherited("agy_patch/pending.py", old_p, new_shared)
    assert ok_shared, "shared constant + comment/docstring change should auto-inherit"

    ok_ctx_ui, _ = is_arch_port_change_inherited(
        "agy_patch/ctx_ui.py",
        '_PRESETS = ("256K", "512K")\ndef f():\n    return 1\n',
        '_PRESETS = ("256K", "375K", "512K", "700K")\ndef f():\n    return 1\n',
    )
    assert ok_ctx_ui, "shared ctx_ui constants should auto-inherit"

    new_logic = '"""Old doc."""\nGEMINI_BLUE, GEMINI_PURPLE, GEMINI_ROSE = 1, 2, 3\nGAP_LEAF_ROOM = 16\ndef helper():\n    return 2\n'
    ok_logic, _ = is_arch_port_change_inherited("agy_patch/pending.py", old_p, new_logic)
    assert not ok_logic, "function body change must require manual port"

    new_non_shared = '"""Old doc."""\nGEMINI_BLUE, GEMINI_PURPLE, GEMINI_ROSE = 1, 2, 3\nGAP_LEAF_ROOM = 32\ndef helper():\n    return 1\n'
    ok_ns, _ = is_arch_port_change_inherited("agy_patch/pending.py", old_p, new_non_shared)
    assert not ok_ns, "non-shared constant change must require manual port"

    # Verify fail-closed security invariants in inspect_upstream
    old_sha = "1" * 40
    new_sha = "2" * 40
    base_state = {
        "upstream_repo": UPSTREAM_REPO,
        "upstream_branch": UPSTREAM_BRANCH,
        "sync_mode": "upstream_first",
        "synced_commit": old_sha,
        "tracked_groups": list(state.get("tracked_groups", [])),
        "excluded_groups": [],
        "sync_policy": policy,
    }
    # 1) Removed direct_sync escalates to manual_review even when apply=False
    with patch.object(
        sys.modules[__name__],
        "http_get_json",
        side_effect=[
            {"sha": new_sha, "commit": {"message": "remove config"}},
            {"ahead_by": 1, "commits": [], "files": [{"filename": "agy-neo.conf", "status": "removed"}]},
        ],
    ):
        res_rm = inspect_upstream(dict(base_state), apply=False)
        assert res_rm["needs_human"] is True and res_rm["buckets"]["manual_review"], res_rm

    # 2) Rename from arch_port_needed into ignored escalates to manual_review
    with patch.object(
        sys.modules[__name__],
        "http_get_json",
        side_effect=[
            {"sha": new_sha, "commit": {"message": "rename arch file"}},
            {
                "ahead_by": 1,
                "commits": [],
                "files": [
                    {"filename": "tests/moved.py", "previous_filename": "agy_patch/ctx_ui.py", "status": "renamed"}
                ],
            },
        ],
    ):
        res_ren = inspect_upstream(dict(base_state), apply=False)
        assert res_ren["needs_human"] is True and res_ren["buckets"]["manual_review"], res_ren

    # 3) Empty compare for non-matching HEAD fails closed
    with patch.object(
        sys.modules[__name__],
        "http_get_json",
        side_effect=[
            {"sha": new_sha, "commit": {"message": "empty compare"}},
            {"ahead_by": 1, "commits": [], "files": []},
        ],
    ):
        res_empty = inspect_upstream(dict(base_state), apply=False)
        assert res_empty["needs_human"] is True and res_empty["empty_compare"] is True, res_empty

    validate_verified_win64_state(state)
    sample_raw = b"win64-verified-binary-payload"
    sample_sha512 = hashlib.sha512(sample_raw).hexdigest()
    sample_url = "https://storage.googleapis.com/antigravity-public/antigravity-cli/1.5.99-987654321/windows-x64/cli_windows_x64.exe"
    meta_latest_key = resolve_verified_win64_metadata(
        "1.5.99",
        sample_raw,
        manifest_info={"latest_version": "1.5.99", "build": "987654321", "url": sample_url, "sha512": sample_sha512.upper()},
    )
    assert meta_latest_key == {
        "version": "1.5.99",
        "build": "987654321",
        "url": sample_url,
        "sha512": sample_sha512,
    }, meta_latest_key
    meta_ver_key = resolve_verified_win64_metadata(
        "1.5.99",
        sample_raw,
        manifest_info={"version": "1.5.99", "url": sample_url, "sha512": sample_sha512},
    )
    assert meta_ver_key == meta_latest_key, meta_ver_key
    assert (
        resolve_verified_win64_metadata(
            "1.5.98",
            sample_raw,
            manifest_info={"version": "1.5.99", "build": "987654321", "url": sample_url, "sha512": sample_sha512},
        )
        is None
    )
    assert (
        resolve_verified_win64_metadata(
            "1.5.99",
            sample_raw,
            manifest_info={"version": "1.5.99", "build": "987654321", "url": sample_url, "sha512": "0" * 128},
        )
        is None
    )

    # Verify normalized site_shapes diff & win64 trial eligibility
    assert normalize_site_shape_key("render.RenderSubagentItem @+0x68 -> `⋆`") == "render.RenderSubagentItem -> `⋆`"
    shapes_v23 = {
        "render.RenderSubagentItem @+0x68 -> `⋆`": ["abc"],
        "render.statusMarker @+0x104 -> `⋆`": ["def"],
    }
    shapes_v25 = {
        "render.RenderSubagentItem @+0x70 -> `⋆`": ["abc"],
        "render.statusMarker @+0x10c -> `⋆`": ["def"],
    }
    assert diff_normalized_site_shape_keys(shapes_v23, shapes_v25) == ([], [])
    shapes_new_site = {
        **shapes_v25,
        "modelapiccpa.(*keepAlives).stopLocked -> clear stale telemetry": ["123"],
    }
    assert diff_normalized_site_shape_keys(shapes_v25, shapes_new_site) == (
        ["modelapiccpa.(*keepAlives).stopLocked -> clear stale telemetry"],
        [],
    )

    trial_buckets = {
        "direct_sync": [{"path": "templates/v1.5.26/prompt_overrides.json", "status": "added"}],
        "auto_inherited": [],
        "manual_review": [],
        "arch_port_needed": [{"path": "agy_patch/tui_styles.py", "status": "modified"}],
        "ignored": [],
        "unknown": [],
    }
    ok_trial, _ = classify_win64_trial_eligibility(
        trial_buckets, added_groups=[], removed_groups=[], added_site_keys=[], removed_site_keys=[]
    )
    assert ok_trial is True
    assert (
        classify_win64_trial_eligibility(
            {**trial_buckets, "arch_port_needed": [{"path": "agy_patch/ops.py", "status": "modified"}]},
            added_groups=[],
            removed_groups=[],
            added_site_keys=[],
            removed_site_keys=[],
        )[0]
        is False
    )
    assert (
        classify_win64_trial_eligibility(
            trial_buckets,
            added_groups=["auto-resume"],
            removed_groups=[],
            added_site_keys=[],
            removed_site_keys=[],
        )[0]
        is False
    )
    assert (
        classify_win64_trial_eligibility(
            trial_buckets,
            added_groups=[],
            removed_groups=[],
            added_site_keys=["new.site -> x"],
            removed_site_keys=[],
        )[0]
        is False
    )
    assert (
        classify_win64_trial_eligibility(
            {**trial_buckets, "manual_review": [{"path": "skills/new/SKILL.md", "status": "added"}]},
            added_groups=[],
            removed_groups=[],
            added_site_keys=[],
            removed_site_keys=[],
        )[0]
        is False
    )
    assert (
        classify_win64_trial_eligibility(
            {**trial_buckets, "arch_port_needed": [{"path": "agy_patch/new_mod.py", "status": "added"}]},
            added_groups=[],
            removed_groups=[],
            added_site_keys=[],
            removed_site_keys=[],
        )[0]
        is False
    )

    print("[OK] sync_upstream.py self-tests passed (classify_path, parse_upstream_groups, auto_promote_templates, upstream_first, ast_inherited, win64_release_gate, win64_trial_gate)")
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="Non-AI upstream sync and deterministic Windows x64 auto-adapter.",
        allow_abbrev=False,
    )
    ap.add_argument("--apply", action="store_true", help="Apply deterministic updates & auto-promote matching templates.")
    ap.add_argument("--binary", type=pathlib.Path, help="Path to Windows antigravity-cli.exe to inspect/verify.")
    ap.add_argument("--skip-upstream", action="store_true", help="Skip GitHub upstream inspection.")
    ap.add_argument("--skip-binary", action="store_true", help="Skip Windows binary inspection/promotion.")
    ap.add_argument(
        "--allow-ahead-of-upstream",
        action="store_true",
        help="Override upstream_first policy and test/promote a newer official agy binary before upstream tracks it.",
    )
    ap.add_argument("--report", type=pathlib.Path, help="Write Markdown summary report to this path.")
    ap.add_argument("--wire", action="store_true", help="Run loopback wire behavioral check when probing binary with --apply.")
    ap.add_argument(
        "--manifest-json",
        type=pathlib.Path,
        help="Optional JSON metadata saved from `check_agy_update_win.py --json` for `latest_verified_win64`.",
    )
    ap.add_argument(
        "--require-win64-metadata",
        action="store_true",
        help="Treat failure to verify/update `latest_verified_win64` during `--apply` as needing attention (exit 2).",
    )
    ap.add_argument(
        "--accept-win64-trial",
        action="store_true",
        help="Allow `win64_trial_eligible` upstream ARM64-only changes to advance `synced_commit` iff `--apply --wire` Windows verification succeeds.",
    )
    ap.add_argument("--json", action="store_true", help="Print JSON summary.")
    ap.add_argument("--self-test", action="store_true", help="Run hermetic unit tests and exit.")
    args = ap.parse_args(argv)

    if args.self_test:
        return run_self_tests()

    state = json.loads(STATE_PATH.read_text(encoding="utf-8"))
    validate_state(state)
    before_state = json.dumps(state, sort_keys=True)
    result: dict[str, Any] = {"needs_human": False}
    manifest_info = (
        json.loads(args.manifest_json.read_text(encoding="utf-8"))
        if args.manifest_json is not None
        else None
    )

    up: dict[str, Any] | None = None
    if not args.skip_upstream:
        up = inspect_upstream(state, apply=args.apply)
        result["upstream"] = up
        if up["needs_human"]:
            result["needs_human"] = True

    bi: dict[str, Any] | None = None
    if not args.skip_binary:
        binary = args.binary or resolve_default_binary()
        bi = inspect_binary(
            binary,
            state,
            apply=args.apply,
            allow_ahead_of_upstream=args.allow_ahead_of_upstream,
            wire=args.wire,
            manifest_info=manifest_info,
            require_win64_metadata=args.require_win64_metadata,
        )
        result["binary"] = bi
        if bi["needs_human"]:
            result["needs_human"] = True

    trial_exit = False
    if up is not None and up.get("win64_trial_eligible"):
        if args.apply and args.accept_win64_trial and not args.skip_binary and args.wire and bi is not None:
            if bi.get("status") == "verified" and not bi.get("needs_human"):
                state["synced_commit"] = up["head_commit"]
                up["status"] = "synced_via_win64_trial"
                up["synced_commit"] = up["head_commit"]
                up["needs_human"] = False
                result["needs_human"] = False
            else:
                result["needs_human"] = True
        elif args.skip_binary:
            trial_exit = True
        else:
            result["needs_human"] = True

    if args.apply and json.dumps(state, sort_keys=True) != before_state:
        STATE_PATH.write_text(json.dumps(state, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    md = render_markdown_report(result)
    if args.report:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(md, encoding="utf-8")

    if args.json:
        print(json.dumps(result, indent=2, ensure_ascii=False))
    else:
        print(md)

    if trial_exit:
        return 3
    return 2 if result["needs_human"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
