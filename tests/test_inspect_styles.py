"""Read-only CLI checks for inspecting the TUI in an upstream release."""

from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
STOCK = next(
    (
        p
        for p in (
            Path.home() / ".local/bin/agy-bin.v1.6.4.orig",
            ROOT / "releases/v1.6.4/unpacked/antigravity",
            ROOT / "releases/1.6.4/unpacked/antigravity",
        )
        if p.is_file()
    ),
    Path.home() / ".local/bin/agy-bin.v1.6.4.orig",
)


class StyleInspectorTests(unittest.TestCase):
    def inspect(self, binary):
        return subprocess.run(
            [sys.executable, ROOT / "inspect_agy.py", "--styles", "--binary", binary],
            capture_output=True, text=True,
        )

    def test_unavailable_metadata_is_reported(self):
        with tempfile.TemporaryDirectory() as tmp:
            binary = Path(tmp) / "agy"
            binary.write_bytes(b"short")
            result = self.inspect(binary)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("unavailable", result.stderr)
        self.assertNotIn("Traceback", result.stderr)

    @unittest.skipUnless(STOCK.is_file(), "requires local agy v1.6.4 stock binary")
    def test_v164_layout_and_glamour(self):
        result = self.inspect(STOCK)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("types.SchemeColors (23 fields", result.stdout)
        self.assertIn("render.Styles (108 fields", result.stdout)
        self.assertRegex(result.stdout, r"\+0x67f8\s+648\s+lipgloss.Style\s+Selection")
        self.assertRegex(result.stdout, r"\+0xbe08\s+648\s+lipgloss.Style\s+VimVisualSelection")
        self.assertIn("unpatched", result.stdout)
        self.assertIn("render.glamourStyle -> inline `code` check reads +0x020 (Accent)", result.stdout)
