"""Production merge-check and upstream-sync gate tests (offline, hermetic)."""
from contextlib import redirect_stderr, redirect_stdout
import copy
import hashlib
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import auto_heal_claude as retired
import sync_upstream as sync_cli
import upstream_review as review
from agy_patch import registry as upstream_registry
from agy_patch_win import registry as win_registry

ROOT = Path(__file__).resolve().parent.parent
OLD = "1" * 40
NEW = "2" * 40
WINDOWS_EXTRA_GROUPS = frozenset({
    "keepalive-interval",
    "prompt-pins",
    "oauth-custom-models",
    "tui-brand",
})


class ProductionGateTest(unittest.TestCase):
    def _make_state(self) -> dict:
        return {
            "upstream_repo": sync_cli.UPSTREAM_REPO,
            "upstream_branch": sync_cli.UPSTREAM_BRANCH,
            "sync_mode": "upstream_first",
            "synced_commit": OLD,
            "latest_verified_agy_version": "1.6.4",
            "latest_verified_win64": {
                "version": "1.6.4",
                "build": "4620199824064512",
                "url": "https://storage.googleapis.com/antigravity-public/antigravity-cli/1.6.4-4620199824064512/windows-x64/cli_windows_x64.exe",
                "sha512": "a" * 128,
            },
            "tracked_groups": [g.name for g in upstream_registry.GROUP_SPECS],
            "excluded_groups": [],
            "sync_policy": {
                "direct_sync_files": ["agy-neo.conf", "gateway_models.example.json"],
                "direct_sync_prefixes": ["templates/v"],
                "manual_review_prefixes": ["skills/", "hooks/"],
                "arch_port_files": [
                    "agy_patch/ctx_ui.py",
                    "agy_patch/tui_styles.py",
                    "agy_patch/ops.py",
                ],
                "ignored_prefixes": ["tests/", "README.md", "statusline.sh"],
            },
        }

    def test_actual_state_schema_and_group_parity(self):
        state = json.loads((ROOT / "upstream_state.json").read_text(encoding="utf-8"))
        sync_cli.validate_state(state)
        sync_cli.validate_verified_win64_state(state)
        review.validate_state(state)

        self.assertEqual(state.get("sync_mode"), "upstream_first")
        self.assertIn("agy_patch/ctx_ui.py", state["sync_policy"]["arch_port_files"])

        upstream_groups = {g.name for g in upstream_registry.GROUP_SPECS}
        win_groups = {g.name for g in win_registry.GROUP_SPECS}
        tracked_groups = set(state.get("tracked_groups", []))
        self.assertEqual(tracked_groups, upstream_groups)
        self.assertTrue(upstream_groups.issubset(win_groups), upstream_groups - win_groups)
        self.assertTrue(WINDOWS_EXTRA_GROUPS.issubset(win_groups), WINDOWS_EXTRA_GROUPS - win_groups)
        self.assertEqual(win_groups, upstream_groups | WINDOWS_EXTRA_GROUPS)

        ver = state["latest_verified_agy_version"]
        self.assertTrue((ROOT / "templates" / f"v{ver}" / "prompt_overrides.json").is_file())

    def test_sync_upstream_readonly_fail_closed_cases(self):
        fixture = self._make_state()
        cases = (
            ("removed_direct", [{"filename": "agy-neo.conf", "status": "removed"}], "manual_review"),
            (
                "renamed_arch_to_ignored",
                [{"filename": "tests/moved.py", "previous_filename": "agy_patch/ctx_ui.py", "status": "renamed"}],
                "manual_review",
            ),
            (
                "renamed_direct_to_ignored",
                [{"filename": "README.md", "previous_filename": "agy-neo.conf", "status": "renamed"}],
                "manual_review",
            ),
            ("unexpected_status", [{"filename": "agy-neo.conf", "status": "copied"}], "unknown"),
            ("path_traversal", [{"filename": "../outside.conf", "status": "modified"}], "unknown"),
            ("empty_compare", [], None),
        )
        for name, rows, expected_bucket in cases:
            with self.subTest(case=name), tempfile.TemporaryDirectory() as td:
                root = Path(td)
                state_path = root / "upstream_state.json"
                state_path.write_text(json.dumps(fixture), encoding="utf-8")
                before = hashlib.sha256(state_path.read_bytes()).digest()
                out = io.StringIO()
                with patch.object(sync_cli, "STATE_PATH", state_path), \
                     patch.object(sync_cli, "ROOT", root), \
                     patch.object(
                         sync_cli,
                         "http_get_json",
                         side_effect=[
                             {"sha": NEW, "commit": {"message": name}},
                             {"ahead_by": 1, "commits": [], "files": rows},
                         ],
                     ), \
                     redirect_stdout(out):
                    rc = sync_cli.main(["--json", "--skip-binary"])
                self.assertEqual(rc, 2)
                result = json.loads(out.getvalue())
                self.assertTrue(result["needs_human"])
                self.assertEqual(result["upstream"]["applied_files"], [])
                self.assertEqual(result["upstream"]["synced_commit"], OLD)
                if expected_bucket is not None:
                    self.assertTrue(result["upstream"]["buckets"][expected_bucket], result)
                else:
                    self.assertTrue(result["upstream"]["empty_compare"])
                self.assertEqual(hashlib.sha256(state_path.read_bytes()).digest(), before)

    def test_apply_does_not_partially_write_when_blocked(self):
        fixture = self._make_state()
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            state_path = root / "upstream_state.json"
            state_path.write_text(json.dumps(fixture), encoding="utf-8")
            cfg = root / "agy-neo.conf"
            cfg.write_bytes(b"original")
            rows = [
                {"filename": "agy-neo.conf", "status": "modified"},
                {"filename": "hooks/new_hook.py", "status": "added"},
            ]
            out = io.StringIO()
            with patch.object(sync_cli, "STATE_PATH", state_path), \
                 patch.object(sync_cli, "ROOT", root), \
                 patch.object(
                     sync_cli,
                     "http_get_json",
                     side_effect=[
                         {"sha": NEW, "commit": {"message": "mixed change"}},
                         {"ahead_by": 1, "commits": [], "files": rows},
                     ],
                 ), \
                 patch.object(sync_cli, "http_get_bytes") as raw_fetch, \
                 redirect_stdout(out):
                rc = sync_cli.main(["--apply", "--json", "--skip-binary"])
            self.assertEqual(rc, 2)
            raw_fetch.assert_not_called()
            self.assertEqual(cfg.read_bytes(), b"original")
            self.assertEqual(json.loads(state_path.read_text(encoding="utf-8"))["synced_commit"], OLD)

    def test_win64_trial_classification_and_ops_hard_block(self):
        fixture = self._make_state()
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            state_path = root / "upstream_state.json"
            state_path.write_text(json.dumps(fixture), encoding="utf-8")
            out = io.StringIO()
            with patch.object(sync_cli, "STATE_PATH", state_path), \
                 patch.object(
                     sync_cli,
                     "http_get_json",
                     side_effect=[
                         {"sha": NEW, "commit": {"message": "arm64 tui fix"}},
                         {"ahead_by": 1, "commits": [], "files": [{"filename": "agy_patch/tui_styles.py", "status": "modified"}]},
                     ],
                 ), \
                 patch.object(sync_cli, "http_get_bytes", side_effect=[b"def f(): return 1\n", b"def f(): return 2\n"]), \
                 redirect_stdout(out):
                rc = sync_cli.main(["--json", "--skip-binary"])
            self.assertEqual(rc, 3)
            res = json.loads(out.getvalue())
            self.assertTrue(res["upstream"]["win64_trial_eligible"])

            out2 = io.StringIO()
            with patch.object(sync_cli, "STATE_PATH", state_path), \
                 patch.object(
                     sync_cli,
                     "http_get_json",
                     side_effect=[
                         {"sha": NEW, "commit": {"message": "ops change"}},
                         {"ahead_by": 1, "commits": [], "files": [{"filename": "agy_patch/ops.py", "status": "modified"}]},
                     ],
                 ), \
                 redirect_stdout(out2):
                rc2 = sync_cli.main(["--json", "--skip-binary"])
            self.assertEqual(rc2, 2)
            res2 = json.loads(out2.getvalue())
            self.assertFalse(res2["upstream"]["win64_trial_eligible"])

    def test_invalid_state_rejected_before_network(self):
        base = self._make_state()
        for key, value in (("sync_mode", "other"), ("upstream_repo", "example/other"), ("synced_commit", "bad-sha")):
            st = copy.deepcopy(base)
            st[key] = value
            with patch.object(sync_cli, "http_get_json") as req:
                with self.assertRaises(ValueError):
                    sync_cli.inspect_upstream(st)
                req.assert_not_called()

    def test_upstream_review_remains_strict_readonly(self):
        state = self._make_state()
        with patch.object(review, "http_get_json") as req:
            with self.assertRaises(ValueError):
                review.inspect_upstream(state, apply=True)
            req.assert_not_called()
        with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as raised:
            review.main(["--apply"])
        self.assertEqual(raised.exception.code, 2)

    def test_retired_auto_heal_always_refuses(self):
        with redirect_stderr(io.StringIO()):
            self.assertEqual(retired.main([]), 2)
            self.assertEqual(retired.main(["--self-test"]), 2)
        with tempfile.TemporaryDirectory() as cwd:
            result = subprocess.run(
                [sys.executable, "-B", str(ROOT / "auto_heal_claude.py")],
                cwd=cwd,
                capture_output=True,
                text=True,
                timeout=20,
            )
            self.assertEqual(result.returncode, 2)
            self.assertIn("Automatic adaptation is unavailable", result.stderr)
            self.assertEqual(list(Path(cwd).iterdir()), [])


if __name__ == "__main__":
    unittest.main()
