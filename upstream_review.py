#!/usr/bin/env python3
"""Conservative, metadata-only upstream review. Never install, patch or publish.

Independent review candidate; not wired into the combined sync/adaptation entry point.
A zero exit status is reserved for the exact reviewed upstream commit; callers
must not interpret an unreviewed diff as authorization to merge or promote it.
"""
from __future__ import annotations

import argparse
import json
import pathlib
import re
import sys
import unittest
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parent
STATE_PATH = ROOT / "upstream_state.json"
REPOSITORY = "appautomaton/agy-neo"
BRANCH = "main"
API = f"https://api.github.com/repos/{REPOSITORY}"
BUCKETS = (
    "direct_sync", "auto_inherited", "manual_review",
    "arch_port_needed", "ignored", "unknown",
)
SHA = re.compile(r"[0-9a-f]{40}\Z")


def http_get_json(url: str):
    # Only URLs built from the pinned repository and locally validated SHAs
    # are passed here. No upstream strings become commands or file paths.
    req = urllib.request.Request(url, headers={
        "User-Agent": "agy-neo-metadata-review/2.0",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    })
    with urllib.request.urlopen(req, timeout=30) as response:
        raw = response.read(8 * 1024 * 1024 + 1)
    if len(raw) > 8 * 1024 * 1024:
        raise ValueError("metadata response exceeds review limit")
    return json.loads(raw)


def validate_sha(value):
    if not isinstance(value, str) or not SHA.fullmatch(value):
        raise ValueError("invalid commit identifier")
    return value


def validate_state(state):
    if state.get("upstream_repo") != REPOSITORY:
        raise ValueError("unexpected upstream repository")
    if state.get("upstream_branch", BRANCH) != BRANCH:
        raise ValueError("unexpected upstream branch")
    if state.get("sync_mode", "upstream_first") != "upstream_first":
        raise ValueError("upstream_first is required")
    validate_sha(state["synced_commit"])
    policy = state["sync_policy"]
    for key in ("direct_sync_files", "direct_sync_prefixes",
                "manual_review_prefixes", "arch_port_files",
                "ignored_prefixes"):
        rows = policy.get(key, [])
        if not isinstance(rows, list) or any(
            not isinstance(row, str) or not row for row in rows
        ):
            raise ValueError(f"malformed policy list: {key}")


def _matches(path, entries):
    return any(path.startswith(e) if e.endswith("/") else path == e for e in entries)


def classify_path(path, policy):
    """Classification is informational only, never permission for a write."""
    if not isinstance(path, str) or not path or any(
        ord(c) < 32 for c in path
    ) or any(p in {"", ".", ".."} for p in path.split("/")):
        return "unknown"
    if path == "agy_patch/ctx_ui.py" or _matches(path, policy.get("manual_review_prefixes", [])):
        return "manual_review"
    if path in policy.get("arch_port_files", []):
        return "arch_port_needed"
    if path in policy.get("direct_sync_files", []):
        return "direct_sync"
    if any(path.startswith(prefix) for prefix in policy.get("direct_sync_prefixes", [])):
        match = re.match(r"^templates/v(\d+\.\d+\.\d+)/", path)
        if not match:
            return "unknown"
        return "direct_sync" if tuple(map(int, match[1].split("."))) >= (1, 5, 21) else "ignored"
    if _matches(path, policy.get("ignored_prefixes", [])):
        return "ignored"
    return "unknown"


def inspect_upstream(state, *, apply=False):
    if apply:
        raise ValueError("automatic writes are not authorized")
    validate_state(state)
    synced = state["synced_commit"]
    head = validate_sha(http_get_json(f"{API}/commits/{BRANCH}")["sha"])
    result = {
        "status": "up_to_date" if synced == head else "needs_manual_port",
        "synced_commit": synced,
        "head_commit": head,
        "commits_ahead": 0,
        "buckets": {bucket: [] for bucket in BUCKETS},
        "applied_files": [],
        "new_upstream_groups": [],
        "needs_human": synced != head,
        "win64_trial_eligible": False,
        "reason": "Exact reviewed commit" if synced == head else "New upstream commit requires explicit integration review",
    }
    if synced == head:
        return result
    compare = http_get_json(f"{API}/compare/{synced}...{head}")
    # A compare response may cap the number of listed files. It is only
    # informative; even an empty list cannot authorize a different HEAD.
    files = compare.get("files", [])
    if not isinstance(files, list):
        raise ValueError("malformed compare files list")
    ahead = compare.get("ahead_by", 0)
    if not isinstance(ahead, int) or isinstance(ahead, bool) or ahead < 0:
        raise ValueError("malformed compare ahead count")
    result["commits_ahead"] = ahead
    for row in files:
        path = row["filename"]
        status = row.get("status")
        category = classify_path(path, state["sync_policy"])
        if category == "direct_sync" and status == "removed":
            category = "manual_review"
        if status == "renamed":
            old = classify_path(row.get("previous_filename"), state["sync_policy"])
            if old in {"manual_review", "arch_port_needed", "unknown"}:
                category = "manual_review"
        if status not in {"added", "modified", "removed", "renamed"}:
            category = "unknown"
        result["buckets"][category].append({"path": path, "status": status})
    return result


def render_markdown_report(result):
    up = result.get("upstream", {})
    # Filenames are emitted as JSON string literals, not Markdown links/HTML.
    lines = ["# Upstream review", f"- Status: {up.get('status', 'failed')}",
             f"- Review required: {result['needs_human']}"]
    if "head_commit" in up:
        lines.extend([f"- Reviewed commit: `{up['synced_commit']}`",
                      f"- Observed commit: `{up['head_commit']}`"])
    for name, rows in up.get("buckets", {}).items():
        lines.append(f"- {name}: {len(rows)}")
    lines.append("- No repository data, template, binary or verified metadata was written.")
    if "error" in result:
        # Avoid reflecting untrusted remote errors or credentials.
        lines.append("- Metadata check failed; approval was not inferred.")
    return "\n".join(lines) + "\n"


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--skip-binary", action="store_true", help="Compatibility flag: binary work is always disabled.")
    parser.add_argument("--json", action="store_true", help="Print JSON report.")
    parser.add_argument("--report", type=pathlib.Path, help="Create a new report file; existing files cannot be replaced.")
    parser.add_argument("--self-test", action="store_true", help="Run offline metadata review tests.")
    args = parser.parse_args(argv)
    if args.self_test:
        if args.json or args.report is not None:
            parser.error("--self-test must be used separately")
        tests = unittest.defaultTestLoader.discover(
            str(ROOT / "tests"), pattern="test_upstream_review.py")
        if tests.countTestCases() == 0:
            print("No review tests found.", file=sys.stderr)
            return 2
        return 0 if unittest.TextTestRunner(verbosity=2).run(tests).wasSuccessful() else 2

    try:
        state = json.loads(STATE_PATH.read_text(encoding="utf-8"))
        up = inspect_upstream(state)
        result = {
            "needs_human": up["needs_human"],
            "upstream": up,
            "binary": {"status": "not_supported_in_metadata_review"},
        }
    except (OSError, KeyError, TypeError, ValueError, RuntimeError, AttributeError):
        result = {
            "needs_human": True,
            "error": "metadata_review_failed",
            "upstream": {"status": "review_failed"},
        }
    report = render_markdown_report(result)
    if args.report is not None:
        try:
            # Exclusive creation; never follow an existing target or truncate
            # a configuration file or prior report. This is only report output.
            with args.report.open("x", encoding="utf-8", newline="\n") as out:
                out.write(report)
        except OSError:
            result["needs_human"] = True
            result["error"] = "report_write_failed"
    print(json.dumps(result, ensure_ascii=True) if args.json else render_markdown_report(result))
    return 2 if result["needs_human"] else 0


if __name__ == "__main__":
    raise SystemExit(main())

