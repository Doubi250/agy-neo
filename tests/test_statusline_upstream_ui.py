"""Run only exact, display-only zsh fragments against synthetic values.

The full statusline reads live settings and runtime state; this suite never
sources it or reads the user's home. Both admitted source blobs are pinned.
"""
import hashlib
import os
from pathlib import Path
import re
import shutil
import shlex
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent.parent
SOURCE = ROOT / "statusline.sh"
BASE = "f8f46f260bf437afb9cab933ed75b2af3c3cce7f"
UPSTREAM = "245f02a651ddd4138626e72e9fda24dd873131f8"


def git_blob_sha(data):
    return hashlib.sha1(b"blob " + str(len(data)).encode() + b"\0" + data).hexdigest()


def extract(source):
    data = source.read_bytes()
    if git_blob_sha(data) not in {BASE, UPSTREAM}:
        raise ValueError("Source blob changed; review fragments before execution")
    text = data.decode("utf-8")
    model = re.search(r"^_agy_format_model_label\(\) \{\n.*?^\}", text, re.M | re.S)
    orch = re.search(r'^if \(\( IS_ORCH \)\); then\n  local _DEF_PLANNER=.*?^fi$', text, re.M | re.S)
    percent = re.search(r"^integer REAL_IN=\$\(\( CUR_IN \+ CACHE_READ \)\)\n.*?^fi$", text, re.M | re.S)
    if not all((model, orch, percent)):
        raise ValueError("Expected presentation fragments not found")
    return model[0], orch[0], percent[0]


@unittest.skipUnless(shutil.which("zsh"), "requires zsh for exact upstream shell semantics")
class DisplayChangeTest(unittest.TestCase):
    def setUp(self):
        # The baseline can be supplied for differential testing, but only
        # the two reviewed Git blobs are allowed to reach the interpreter.
        self.source = Path(os.environ.get("AGY_STATUSLINE_TEST_SOURCE", SOURCE))
        self.model, self.orch, self.percent = extract(self.source)

    def run_fragment(self, fragment):
        with tempfile.TemporaryDirectory() as directory:
            env = {"PATH": os.environ.get("PATH", ""), "HOME": directory,
                   "ZDOTDIR": directory, "LC_ALL": "C"}
            result = subprocess.run(
                [shutil.which("zsh"), "-f", "-c", "setopt NO_UNSET\n" + fragment],
                cwd=directory, env=env, capture_output=True, text=True, timeout=15)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(list(Path(directory).iterdir()), [])
            return result.stdout.strip()

    def test_exact_upstream_blob(self):
        self.assertEqual(git_blob_sha(self.source.read_bytes()), UPSTREAM)

    def test_helium_label(self):
        output = self.run_fragment(self.model + '\n_MODEL_FMT=""\n_agy_format_model_label "gemini-helium-high" "Gemini Helium" high\nprint -r -- "$_MODEL_FMT"')
        self.assertEqual(output, "He-high")

    def test_existing_neon_label(self):
        output = self.run_fragment(self.model + '\n_MODEL_FMT=""\n_agy_format_model_label "gemini-4-neon-high" "Gemini Neon" high\nprint -r -- "$_MODEL_FMT"')
        self.assertEqual(output, "Ne-high")

    def test_helium_orchestrator_display_fallback(self):
        pre = 'integer IS_ORCH=1\nMODEL_PROBE=gemini-helium-high\nORCH_PLANNER=""\nORCH_EXECUTOR=""\n'
        output = self.run_fragment(pre + self.orch + '\nprint -r -- "$ORCH_PLANNER|$ORCH_EXECUTOR"')
        self.assertEqual(output, "gemini-4-carbon-high|gemini-helium-high")

    def test_explicit_display_labels_preserved(self):
        pre = 'integer IS_ORCH=1\nMODEL_PROBE=gemini-helium-high\nORCH_PLANNER=fixture-a\nORCH_EXECUTOR=fixture-b\n'
        output = self.run_fragment(pre + self.orch + '\nprint -r -- "$ORCH_PLANNER|$ORCH_EXECUTOR"')
        self.assertEqual(output, "fixture-a|fixture-b")

    def percentage(self, cur, cache, window, raw):
        pre = f"integer CUR_IN={cur} CACHE_READ={cache} EFF_WIN={window}\nfloat RAW_USED_PCT={raw}\n"
        return float(self.run_fragment(pre + self.percent + '\nprintf "%.2f\\n" "$USED_PCT"'))

    def test_full_context_not_underreported(self):
        self.assertEqual(self.percentage(600, 100, 1000, 101), 101)

    def test_underfull_percentage_unchanged(self):
        self.assertEqual(self.percentage(600, 100, 1000, 75), 70)

    def test_computed_larger_percentage_preserved(self):
        self.assertEqual(self.percentage(1100, 100, 1000, 101), 120)

    def test_unknown_window_uses_reported_value(self):
        self.assertEqual(self.percentage(500, 100, 0, 42), 42)

    @unittest.skipUnless(os.environ.get("AGY_STATUSLINE_BASELINE_SOURCE"), "requires pinned old source for differential")
    def test_existing_model_labels_differential(self):
        old_model, _, _ = extract(Path(os.environ["AGY_STATUSLINE_BASELINE_SOURCE"]))
        cases = [
            ("gemini-4-neon-high", "Gemini Neon", "high"),
            ("gemini-4-carbon-medium", "Gemini Carbon", "medium"),
            ("gemini-4-hydrogen-low", "Gemini Hydrogen", "low"),
            ("orchestrator", "Orchestrator", ""),
            ("fixture-unknown", "Fixture Unknown", "high"),
        ]
        for values in cases:
            tail = '\n_MODEL_FMT=""\n_agy_format_model_label ' + " ".join(shlex.quote(v) for v in values) + '\nprint -r -- "$_MODEL_FMT"'
            with self.subTest(values=values):
                self.assertEqual(self.run_fragment(old_model + tail), self.run_fragment(self.model + tail))

    @unittest.skipUnless(os.environ.get("AGY_STATUSLINE_BASELINE_SOURCE"), "requires pinned old source for differential")
    def test_existing_orchestrator_labels_differential(self):
        _, old_orch, _ = extract(Path(os.environ["AGY_STATUSLINE_BASELINE_SOURCE"]))
        for value in ("gemini-4-neon-high", "gemini-4-carbon-high", "gemini-4-hydrogen-high", "fixture-unknown"):
            pre = "integer IS_ORCH=1\nMODEL_PROBE=" + shlex.quote(value) + '\nORCH_PLANNER=""\nORCH_EXECUTOR=""\n'
            tail = '\nprint -r -- "$ORCH_PLANNER|$ORCH_EXECUTOR"'
            with self.subTest(value=value):
                self.assertEqual(self.run_fragment(pre + old_orch + tail), self.run_fragment(pre + self.orch + tail))

    @unittest.skipUnless(os.environ.get("AGY_STATUSLINE_BASELINE_SOURCE"), "requires pinned old source for differential")
    def test_ordinary_context_display_differential(self):
        _, _, old_percent = extract(Path(os.environ["AGY_STATUSLINE_BASELINE_SOURCE"]))
        for cur, cache, window, raw in (
            (0,0,1000,0), (200,0,1000,21), (400,200,1000,61),
            (900,0,1000,90), (1000,100,1000,100), (500,100,0,42),
        ):
            pre = f"integer CUR_IN={cur} CACHE_READ={cache} EFF_WIN={window}\nfloat RAW_USED_PCT={raw}\n"
            tail = '\nprintf "%.2f\\n" "$USED_PCT"'
            with self.subTest(values=(cur, cache, window, raw)):
                self.assertEqual(self.run_fragment(pre + old_percent + tail), self.run_fragment(pre + self.percent + tail))


if __name__ == "__main__":
    unittest.main()
