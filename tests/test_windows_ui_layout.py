"""Synthetic tests of read-only visual metadata checks; no binary patching."""
import hashlib
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import inspect_windows_ui_layout as layout


class Reader:
    def __init__(self, rows=None):
        self.rows = rows or {
            "*types.SchemeColors": (400, {**{f"color{i}": i for i in range(16)},
                **{name: 0 for name in ("Accent", "UserFg", "Border", "AgentFg", "Fg", "ToolFg", "MutedFg")}}),
            "*render.Styles": (25000, {
                **{f"style{i}": i for i in range(104)},
                "Selection": 0, "VimVisualSelection": 1, "ToolArgs": 2, "UserMsg": 3}),
            "*lipgloss.Style": (648, {"props": 0, "attrs": 1, "width": 2}),
        }

    def parse_pe(self, raw):
        return object()

    def go_struct_field_offsets(self, raw, pe, name):
        return self.rows[name]


class LayoutTest(unittest.TestCase):
    def test_expected_layout_contract(self):
        result = layout.describe_layout(Reader(), b"synthetic")
        self.assertTrue(all(row["matches_upstream_layout_contract"] for row in result.values()))
        self.assertNotIn("offset", str(result))

    def test_missing_display_field_fails(self):
        reader = Reader()
        del reader.rows["*render.Styles"][1]["VimVisualSelection"]
        result = layout.describe_layout(reader, b"synthetic")
        self.assertFalse(result["render.Styles"]["required_display_fields_present"])
        self.assertFalse(result["render.Styles"]["matches_upstream_layout_contract"])

    def test_style_size_change_fails(self):
        reader = Reader()
        reader.rows["*lipgloss.Style"] = (656, {})
        self.assertFalse(layout.describe_layout(reader, b"synthetic")["lipgloss.Style"]["matches_upstream_layout_contract"])

    def test_wrong_hash_refuses_before_metadata_access(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "fixture.exe"
            path.write_bytes(b"x")
            with patch.object(layout, "STOCK_BYTES", 1), patch.object(layout, "load_metadata_reader") as loader:
                with self.assertRaisesRegex(ValueError, "SHA-512"):
                    layout.inspect_stock(path)
                loader.assert_not_called()
            self.assertEqual(path.read_bytes(), b"x")

    def test_pinned_fixture_is_read_only(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "fixture.exe"
            data = b"fixture"
            path.write_bytes(data)
            with patch.object(layout, "STOCK_BYTES", len(data)), patch.object(layout, "STOCK_SHA512", hashlib.sha512(data).hexdigest()):
                result = layout.inspect_stock(path, reader=Reader())
            self.assertTrue(result["layout_contract_ok"])
            self.assertEqual(path.read_bytes(), data)
            self.assertEqual(list(Path(directory).iterdir()), [path])


if __name__ == "__main__":
    unittest.main()
