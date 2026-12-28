"""Entry-point and production-wiring checks; no actual binary/AI invocation."""
from contextlib import redirect_stdout, redirect_stderr
import hashlib
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import sync_upstream as cli
import upstream_review as review
import auto_heal_claude as retired

ROOT = Path(__file__).resolve().parent.parent
OLD = "1" * 40
NEW = "2" * 40


class ProductionGateTest(unittest.TestCase):
    def test_production_uses_strict_functions_only(self):
        self.assertIs(cli.main, review.main)
        self.assertIs(cli.inspect_upstream, review.inspect_upstream)
        self.assertIs(cli.classify_path, review.classify_path)
        self.assertFalse(hasattr(cli, "inspect_binary"))
        self.assertFalse(hasattr(cli, "auto_promote_templates"))

    def test_production_entry_with_mock_upstream(self):
        fixture = {
            "upstream_repo": review.REPOSITORY,
            "upstream_branch": review.BRANCH,
            "sync_mode": "upstream_first",
            "synced_commit": OLD,
            "sync_policy": {
                "direct_sync_files": ["agy-neo.conf"],
                "manual_review_prefixes": ["agy_patch/ctx_ui.py"],
            },
            "latest_verified_agy_version": "1.6.0",
            "latest_verified_win64": {"version": "1.6.0", "opaque": "fixture"},
        }
        with tempfile.TemporaryDirectory() as directory:
            state = Path(directory) / "upstream_state.json"
            state.write_text(json.dumps(fixture), encoding="utf-8")
            before = hashlib.sha256(state.read_bytes()).digest()
            config = Path(directory) / "agy-neo.conf"
            config.write_bytes(b"original")
            rows = [{"filename": "agy-neo.conf", "status": "modified"},
                    {"filename": "agy_patch/ctx_ui.py", "status": "added"}]
            out = io.StringIO()
            with patch.object(review, "STATE_PATH", state), \
                 patch.object(review, "http_get_json", side_effect=[
                     {"sha": NEW}, {"ahead_by": 1, "files": rows}]), \
                 redirect_stdout(out):
                self.assertEqual(cli.main(["--json", "--skip-binary"]), 2)
            result = json.loads(out.getvalue())
            self.assertTrue(result["needs_human"])
            self.assertEqual(result["upstream"]["applied_files"], [])
            self.assertEqual(result["upstream"]["synced_commit"], OLD)
            self.assertEqual(hashlib.sha256(state.read_bytes()).digest(), before)
            self.assertEqual(config.read_bytes(), b"original")
            self.assertEqual(set(p.name for p in Path(directory).iterdir()),
                             {"upstream_state.json", "agy-neo.conf"})

    def test_retired_entry_always_refuses(self):
        with redirect_stderr(io.StringIO()):
            self.assertEqual(retired.main([]), 2)
            self.assertEqual(retired.main(["arbitrary-legacy-argument"]), 2)

    def test_subprocess_entry_rejects_old_operations(self):
        for flag in ("--apply", "--wire", "--allow-ahead-of-upstream",
                     "--accept-win64-trial", "--skip-upstream"):
            with self.subTest(flag=flag), tempfile.TemporaryDirectory() as cwd:
                result = subprocess.run(
                    [sys.executable, "-B", str(ROOT / "sync_upstream.py"), flag],
                    cwd=cwd, capture_output=True, text=True, timeout=20)
                self.assertEqual(result.returncode, 2)
                self.assertIn("unrecognized arguments", result.stderr)
                self.assertEqual(list(Path(cwd).iterdir()), [])

    def test_retired_subprocess_does_not_execute(self):
        with tempfile.TemporaryDirectory() as cwd:
            result = subprocess.run(
                [sys.executable, "-B", str(ROOT / "auto_heal_claude.py")],
                cwd=cwd, capture_output=True, text=True, timeout=20)
            self.assertEqual(result.returncode, 2)
            self.assertIn("Automatic adaptation is unavailable", result.stderr)
            self.assertEqual(list(Path(cwd).iterdir()), [])

    def test_actual_policy_is_upstream_first_and_pins_ui_review(self):
        state = json.loads((ROOT / "upstream_state.json").read_text(encoding="utf-8"))
        self.assertEqual(state.get("sync_mode"), "upstream_first")
        self.assertIn("agy_patch/ctx_ui.py", state["sync_policy"]["manual_review_prefixes"])
        review.validate_state(state)


if __name__ == "__main__":
    unittest.main()

