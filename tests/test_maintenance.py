"""Regression tests for upgrade checks. No network access or real installation needed."""

from contextlib import redirect_stdout
import io
from pathlib import Path
import struct
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import probe_agy
import prompt_templates
from agy_patch import doctor, ops
from agy_patch.asm import PatchSite
from agy_patch.registry import GroupSpec


class MaintenanceTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def test_no_update_never_deletes_caller_files(self):
        marker = self.root / "old/agy"
        marker.parent.mkdir()
        marker.write_text("mine")
        result = subprocess.CompletedProcess([], 0, "Up to date.", "")
        with patch.object(probe_agy.subprocess, "run", return_value=result), redirect_stdout(io.StringIO()):
            self.assertEqual(probe_agy.rehearse(None, marker, self.root, False), 0)
        self.assertEqual(marker.read_text(), "mine")
        self.assertEqual(list(self.root.iterdir()), [marker.parent])

    def test_rehearsal_never_declares_skips_or_differences_passed(self):
        for verdict, code in (("ok", 0), ("READ", 2), ("skip", 2), ("FAIL", 1), ("REVIEW", 1)):
            with self.subTest(verdict=verdict), redirect_stdout(io.StringIO()) as output:
                result = probe_agy._rehearsal_result([("resolve", "ok", ""), ("wire", verdict, "")])
                self.assertEqual(result, code)
                self.assertEqual("checks passed" in output.getvalue(), code == 0)

    def test_stage_refuses_an_existing_directory(self):
        existing = self.root / "agy"
        existing.write_text("mine")
        with self.assertRaises(FileExistsError):
            probe_agy._stage(existing, self.root)
        self.assertEqual(existing.read_text(), "mine")

    def test_stock_dump_is_not_a_prompt_package(self):
        base = self.root / "v1.5.30"
        (base / "stock").mkdir(parents=True)
        with patch.object(prompt_templates, "TEMPLATES_ROOT", self.root):
            for strict in (False, True):
                with self.assertRaisesRegex(RuntimeError, "Incomplete prompt package"):
                    prompt_templates.resolve_overrides(b"", "1.5.30", strict=strict)
            (base / "system_prompts").mkdir()
            (base / "prompt_overrides.json").write_text('{"templates": {}}')
            with self.assertRaisesRegex(RuntimeError, "No prompt overrides"):
                prompt_templates.resolve_overrides(b"", "1.5.30", strict=True)

    def test_custom_apply_leaves_home_alone(self):
        target = self.root / "agy"
        with (patch("sys.argv", ["patch_agy.py", "--apply", "--binary", str(target)]),
              patch.object(ops, "apply_patch") as apply,
              patch.object(ops, "_sync_file_atomic") as sync,
              patch.object(ops, "_ensure_neo_conf") as config,
              patch.object(ops, "_sync_skills_and_hooks") as skills,
              patch.object(ops, "print_status", return_value=True)):
            self.assertEqual(ops.main(), 0)
        apply.assert_called_once_with(target)
        for operation in (sync, config, skills):
            operation.assert_not_called()

    def test_status_fails_on_missing_binary(self):
        with patch("sys.argv", ["patch_agy.py", "--status", "--binary", str(self.root / "absent")]), \
                patch.object(ops, "SETTINGS_PATH", self.root / "settings"), redirect_stdout(io.StringIO()):
            self.assertEqual(ops.main(), 1)

    def test_diff_preserves_branch_kind_and_condition(self):
        def diff(x, y):
            return probe_agy._word_diff(struct.pack("<I", x), struct.pack("<I", y))
        self.assertFalse(diff(0x94000001, 0x94000ABC))
        self.assertTrue(diff(0x94000001, 0x14000001))
        self.assertTrue(diff(0x54000060, 0x54000061))
        self.assertTrue(diff(0x54000060, 0xD503201F))

    def test_ambiguous_or_overlapping_sites_fail_closed(self):
        first = PatchSite("test", "one", 0, 0, bytes(4), b"abcd")
        with patch.object(ops, "_text_section", return_value=(0, 8)):
            self.assertEqual(len(ops.stock_shapes(bytes(8), (first,))), 1)
            for second in (first._replace(offset=4), first._replace(name="two", offset=2),
                           first._replace(name="two", offset=6)):
                with self.assertRaises(RuntimeError):
                    ops.stock_shapes(bytes(8), (first, second))

    def test_doctor_reports_missing_install(self):
        with (patch.object(doctor.paths, "AGY_BINARY_TARGET", self.root / "absent"),
              redirect_stdout(io.StringIO()) as output):
            self.assertEqual(doctor.diagnose(), 1)
        self.assertIn("Missing binary", output.getvalue())

    def test_doctor_allows_retirable_empty_group(self):
        stock = self.root / "stock"
        stock.write_bytes(b"stock-bytes")
        by_name = {spec.name: spec for spec in doctor.GROUP_SPECS}
        spec_required = by_name["auto-update"]
        spec_retirable = GroupSpec(
            name="retired-example",
            required=(),
            any_of=(),
            needs=None,
            resolve=lambda *args: (),
            retirable=True,
        )
        self.assertTrue(spec_retirable.retirable)
        self.assertFalse(spec_required.retirable)
        for spec, expected_rc in ((spec_retirable, 0), (spec_required, 2)):
            with (
                self.subTest(group=spec.name),
                patch.object(doctor, "GROUP_SPECS", (spec,)),
                patch.object(doctor, "_verify_signature"),
                patch.object(doctor.paths, "AGY_BINARY_TARGET", self.root / "absent"),
                patch.object(doctor.ops, "detect_binary_version", return_value="1.6.2"),
                patch.object(doctor, "resolve_site_groups", return_value={spec.name: ()}),
                patch.object(doctor.ops, "stock_shapes", return_value={}),
                patch.object(doctor.ops, "unreviewed_shapes", return_value=[]),
                redirect_stdout(io.StringIO()) as output,
            ):
                self.assertEqual(doctor.diagnose(stock, verbose=True), expected_rc)
                if expected_rc == 0:
                    self.assertIn("(retired)", output.getvalue())
                else:
                    self.assertIn("No sites resolved", output.getvalue())


if __name__ == "__main__":
    unittest.main()
