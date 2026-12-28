#!/usr/bin/env python3
"""Read-only Windows stock TUI layout acceptance, not a patch or release test."""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent
STOCK_BYTES = 335365632
STOCK_SHA512 = "23a63ac81eac53b55b62f41638b684a38c80a961a875999e71a14279e6e338582264a270c1fa09871006522839c3af8dd1e22a980f14e6e6728c90fced14bb2c"


def load_metadata_reader():
    # Load the generic read-only PE/Go metadata reader by its own file;
    # importing the patch package itself would initialize its patch registry.
    spec = importlib.util.spec_from_file_location(
        "_standalone_ui_pe_reader", ROOT / "agy_patch_win" / "pe.py"
    )
    if spec is None or spec.loader is None:
        raise RuntimeError("PE metadata reader unavailable")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def describe_layout(reader, raw):
    pe = reader.parse_pe(raw)
    out = {}
    for name, count, required, expected_size in (
        ("*types.SchemeColors", 23, ("Accent", "UserFg", "Border", "AgentFg", "Fg", "ToolFg", "MutedFg"), None),
        ("*render.Styles", 108, ("ToolArgs", "Selection", "VimVisualSelection", "UserMsg"), None),
        ("*lipgloss.Style", None, ("props", "attrs", "width"), 648),
    ):
        size, fields = reader.go_struct_field_offsets(raw, pe, name)
        # Report shape and field availability only. No addresses, offsets,
        # executable content, patch construction, or native code invocation.
        valid_count = count is None or len(fields) == count
        valid_size = expected_size is None or size == expected_size
        valid_fields = all(field in fields for field in required)
        out[name[1:]] = {
            "field_count": len(fields),
            "layout_size": size,
            "required_display_fields_present": valid_fields,
            "matches_upstream_layout_contract": valid_count and valid_size and valid_fields,
        }
    return out


def inspect_stock(path, *, reader=None, expected_sha512=None, build_label=None):
    expected = STOCK_SHA512 if expected_sha512 is None else expected_sha512.strip().lower()
    if expected_sha512 is None and path.stat().st_size != STOCK_BYTES:
        raise ValueError("not the exact pinned official build (size mismatch)")
    raw = path.read_bytes()
    if hashlib.sha512(raw).hexdigest().lower() != expected:
        raise ValueError("not the exact pinned official build (SHA-512 mismatch)")
    if reader is None:
        reader = load_metadata_reader()
    types = describe_layout(reader, raw)
    return {
        "build": build_label or ("1.6.4-4620199824064512" if expected_sha512 is None else "verified-sha512"),
        "stock_sha512_matches": True,
        "types": types,
        "layout_contract_ok": all(v["matches_upstream_layout_contract"] for v in types.values()),
        "scope": "read-only ordinary visual layout metadata; not interactive UI or patch validation",
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("binary", type=pathlib.Path)
    parser.add_argument("--expected-sha512", help="Override expected SHA-512 digest (128 hex chars) for newer verified builds.")
    parser.add_argument("--build-label", help="Optional build label reported in JSON output.")
    args = parser.parse_args(argv)
    try:
        result = inspect_stock(args.binary, expected_sha512=args.expected_sha512, build_label=args.build_label)
    except (OSError, ValueError, RuntimeError, KeyError) as exc:
        print(f"UI layout inspection failed: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2))
    return 0 if result["layout_contract_ok"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
