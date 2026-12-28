"""Offline tests of the proposed read-only entry point and its review boundary."""
from contextlib import redirect_stdout, redirect_stderr
import copy
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import upstream_review as gate

BASE = "1" * 40
HEAD = "2" * 40
UI = "agy_patch/ctx_ui.py"


class ReviewPolicyTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.state = {
            "upstream_repo": gate.REPOSITORY,
            "upstream_branch": gate.BRANCH,
            "sync_mode": "upstream_first",
            "synced_commit": BASE,
            "latest_verified_agy_version": "1.6.0",
            "latest_verified_win64": {"version": "1.6.0", "opaque_fixture": True},
            "sync_policy": {
                "direct_sync_files": ["agy-neo.conf", "gateway_models.example.json"],
                "direct_sync_prefixes": ["templates/v"],
                "manual_review_prefixes": ["hooks/"],
                "arch_port_files": ["agy_patch/registry.py"],
                "ignored_prefixes": ["tests/", "README.md"],
            },
        }
        self.state_file = self.root / "upstream_state.json"
        self.state_file.write_text(json.dumps(self.state), encoding="utf-8")
        self.original = self.state_file.read_bytes()
        self.cfg = self.root / "agy-neo.conf"
        self.cfg.write_bytes(b"original fixture")
        self.state_patch = patch.object(gate, "STATE_PATH", self.state_file)
        self.state_patch.start()
        self.addCleanup(self.state_patch.stop)

    def run_cli(self, rows=None, *, head=HEAD, args=("--json", "--skip-binary"),
                compare=None):
        compare = {"ahead_by": 1, "files": rows or []} if compare is None else compare
        stdout = io.StringIO()
        with patch.object(gate, "http_get_json", side_effect=[{"sha": head}, compare]) as request:
            with redirect_stdout(stdout):
                rc = gate.main(list(args))
        return rc, json.loads(stdout.getvalue()), request.call_count

    def unchanged(self, allow_report=False):
        self.assertEqual(self.state_file.read_bytes(), self.original)
        self.assertEqual(self.cfg.read_bytes(), b"original fixture")
        expected = {"upstream_state.json", "agy-neo.conf"}
        if allow_report:
            expected.add("report.md")
        self.assertEqual(set(p.name for p in self.root.iterdir()), expected)

    def blocked(self, row, bucket):
        rc, result, count = self.run_cli([
            {"filename": "agy-neo.conf", "status": "modified"}, row])
        self.assertEqual(rc, 2)
        self.assertTrue(result["needs_human"])
        self.assertFalse(result["upstream"]["win64_trial_eligible"])
        self.assertEqual(result["binary"]["status"], "not_supported_in_metadata_review")
        self.assertEqual(result["upstream"]["applied_files"], [])
        self.assertIn(row["filename"], [i["path"] for i in result["upstream"]["buckets"][bucket]])
        self.assertEqual(count, 2)
        self.unchanged()

    def test_initial_no_change(self):
        rc, r, count = self.run_cli(head=BASE)
        self.assertEqual((rc, count), (0, 1))
        self.assertEqual(r["upstream"]["status"], "up_to_date")
        self.unchanged()

    def test_add_ui(self):
        self.blocked({"filename": UI, "status": "added"}, "manual_review")

    def test_modify_ui(self):
        self.blocked({"filename": UI, "status": "modified"}, "manual_review")

    def test_remove_ui(self):
        self.blocked({"filename": UI, "status": "removed"}, "manual_review")

    def test_rename_from_review(self):
        self.blocked({"filename": "tests/fixture.py", "previous_filename": UI,
                      "status": "renamed"}, "manual_review")

    def test_rename_into_review(self):
        self.blocked({"filename": UI, "previous_filename": "tests/fixture.py",
                      "status": "renamed"}, "manual_review")

    def test_removed_direct(self):
        self.blocked({"filename": "gateway_models.example.json",
                      "status": "removed"}, "manual_review")

    def test_report_only_removed_direct(self):
        rc, r, _ = self.run_cli([{"filename": "gateway_models.example.json", "status": "removed"}],
                                 args=("--json",))
        self.assertEqual(rc, 2)
        self.assertTrue(r["needs_human"])
        self.assertEqual(len(r["upstream"]["buckets"]["manual_review"]), 1)
        self.unchanged()

    def test_unknown(self):
        self.blocked({"filename": UI + ".new", "status": "added"}, "unknown")

    def test_config_only_is_reported_without_authorizing_workflow_merge(self):
        rc, r, _ = self.run_cli([{"filename": "agy-neo.conf", "status": "modified"}])
        self.assertEqual(rc, 2)
        self.assertEqual(len(r["upstream"]["buckets"]["direct_sync"]), 1)
        self.unchanged()

    def test_template_change_never_promotes(self):
        rc, r, _ = self.run_cli([{"filename": "templates/v1.6.4/a.json", "status": "added"}])
        self.assertEqual(rc, 2)
        self.assertEqual(r["upstream"]["applied_files"], [])
        self.unchanged()

    def test_ignored_only_never_authorizes_merge(self):
        rc, r, _ = self.run_cli([{"filename": "README.md", "status": "modified"}])
        self.assertEqual(rc, 2)
        self.assertEqual(len(r["upstream"]["buckets"]["ignored"]), 1)
        self.unchanged()

    def test_changed_head_empty_compare(self):
        self.assertEqual(self.run_cli([])[0], 2)
        self.unchanged()

    def test_incomplete_or_invalid_metadata(self):
        self.assertEqual(self.run_cli(compare={"files": "not a list"})[0], 2)
        self.assertEqual(self.run_cli(head="not-a-sha")[0], 2)
        self.unchanged()

    def test_network_error_fails_closed(self):
        out = io.StringIO()
        with patch.object(gate, "http_get_json", side_effect=OSError("fixture")), redirect_stdout(out):
            self.assertEqual(gate.main(["--json", "--skip-binary"]), 2)
        self.assertTrue(json.loads(out.getvalue())["needs_human"])
        self.unchanged()

    def test_illegal_mode_and_repo(self):
        for key, value in (("sync_mode", "other"), ("upstream_repo", "example/other")):
            state = copy.deepcopy(self.state)
            state[key] = value
            with patch.object(gate, "http_get_json") as request:
                with self.assertRaises(ValueError):
                    gate.inspect_upstream(state)
                request.assert_not_called()
        self.unchanged()

    def test_old_apply_rejected_before_network_or_write(self):
        with patch.object(gate, "http_get_json") as request, redirect_stderr(io.StringIO()):
            for arg in ("--apply", "--binary", "--wire", "--skip-upstream",
                        "--manifest-json", "--require-win64-metadata",
                        "--allow-ahead-of-upstream", "--accept-win64-trial",
                        "--allow", "--accept"):
                with self.subTest(arg=arg), self.assertRaises(SystemExit) as raised:
                    gate.main([arg])
                self.assertEqual(raised.exception.code, 2)
            request.assert_not_called()
        self.unchanged()

    def test_api_apply_rejected(self):
        before = copy.deepcopy(self.state)
        with patch.object(gate, "http_get_json") as request, self.assertRaises(ValueError):
            gate.inspect_upstream(self.state, apply=True)
        request.assert_not_called()
        self.assertEqual(self.state, before)
        self.unchanged()

    def test_repeat_report_idempotent(self):
        rows = [{"filename": UI, "status": "modified"}]
        self.assertEqual(self.run_cli(rows), self.run_cli(rows))
        self.unchanged()

    def test_report_cannot_replace_state(self):
        rc, r, _ = self.run_cli(head=BASE, args=("--json", "--report", str(self.state_file)))
        self.assertEqual(rc, 2)
        self.assertEqual(r["error"], "report_write_failed")
        self.unchanged()

    def test_new_report_only(self):
        rc, r, _ = self.run_cli(head=BASE, args=("--json", "--report", str(self.root / "report.md")))
        self.assertEqual(rc, 0)
        self.assertTrue((self.root / "report.md").is_file())
        self.unchanged(allow_report=True)


if __name__ == "__main__":
    unittest.main()

