#!/usr/bin/env python3
"""Locate agy's embedded system prompt templates in Windows PE32+ and reconcile with `templates/`.

Each `embed.FS` file entry stores `(name_va, name_len, data_va, data_len)` in `.rdata`.
`templates/v<version>/system_prompts/` holds only templates overridden in that release:
empty files blank the section via a Go comment; non-empty files are padded to exact slot length.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import struct
import sys
from typing import NamedTuple

from agy_patch_win.pe import PEInfo, parse_pe

TEMPLATE_ROOT = b"google3/third_party/jetski/prompt/template_provider/templates/"
TEMPLATE_DIR = TEMPLATE_ROOT + b"system_prompts/"
TEMPLATES_ROOT = pathlib.Path(__file__).resolve().parent.parent / "templates"


class TemplateSlot(NamedTuple):
    name: str
    offset: int
    va: int
    content: bytes


class Override(NamedTuple):
    name: str
    action: str  # "blank" or "replace"
    slot: TemplateSlot
    patched: bytes
    original: bytes | None


def find_template(data: bytes | bytearray, pe: PEInfo, name: str) -> TemplateSlot:
    """Locate a single template inside `system_prompts/` via PE `.rdata` `embed.FS` entry."""
    path = TEMPLATE_DIR + name.encode("utf-8")
    entries: list[int] = []
    pos = 0
    while (pos := data.find(path, pos)) != -1:
        str_va = pe.try_off_to_va(pos)
        if str_va is not None:
            key = struct.pack("<QQ", str_va, len(path))
            hit = data.find(key)
            if hit != -1:
                entries.append(hit)
        pos += 1
    if len(entries) != 1:
        raise RuntimeError(f"Expected one embed.FS entry for {name}, found {len(entries)}")
    data_va, data_len = struct.unpack_from("<QQ", data, entries[0] + 16)
    offset = pe.va_to_off(data_va)
    content = bytes(data[offset : offset + data_len])
    if b"\x00" in content:
        raise RuntimeError(f"embed.FS entry for {name} does not point at template text")
    return TemplateSlot(name, offset, data_va, content)


def iter_templates(data: bytes | bytearray, pe: PEInfo) -> list[TemplateSlot]:
    """Walk every embedded template around `identity.tmpl`'s 48-byte `embed.FS` entry."""
    anchor = find_template(data, pe, "identity.tmpl")
    anchor_name = TEMPLATE_DIR + b"identity.tmpl"
    anchor_name_off = data.find(anchor_name)
    anchor_name_va = pe.off_to_va(anchor_name_off)
    first = data.find(struct.pack("<QQQ", anchor_name_va, len(anchor_name), anchor.va))
    if first < 0:
        raise RuntimeError("Failed to locate identity.tmpl embed.FS entry record")

    slots: list[TemplateSlot] = []
    for step in (-48, 48):
        entry = first if step > 0 else first - 48
        while 0 <= entry <= len(data) - 32:
            name_va, name_len, data_va, data_len = struct.unpack_from("<QQQQ", data, entry)
            if not 0 < name_len < 512:
                break
            name_off = pe.try_va_to_off(name_va)
            if name_off is None or name_off + name_len > len(data):
                break
            name = bytes(data[name_off : name_off + name_len])
            if not name.startswith(TEMPLATE_ROOT):
                break
            if data_len:
                data_off = pe.try_va_to_off(data_va)
                if data_off is None:
                    break
                content = bytes(data[data_off : data_off + data_len])
                slots.append(TemplateSlot(name[len(TEMPLATE_ROOT) :].decode(), data_off, data_va, content))
            entry += step
    return sorted(slots)


def comment_padding(length: int) -> bytes:
    """Return `length` bytes rendering to nothing; Go comment when >= 12 bytes."""
    if length < 12:
        return b" " * length
    return b"{{- /*" + b" " * (length - 12) + b"*/ -}}"


def fill_slot(name: str, text: bytes, slot_length: int) -> bytes:
    """Pad `text` to exact `slot_length` bytes using a no-op Go template comment."""
    if len(text) > slot_length:
        raise RuntimeError(f"{name}: replacement is {len(text)}B but slot holds {slot_length}B")
    if not text and slot_length < 12:
        raise RuntimeError(f"{name}: slot too small to blank ({slot_length}B)")
    return text + comment_padding(slot_length - len(text))


def version_dir(version: str) -> pathlib.Path:
    """Locate `templates/v<version>/`, raising a helpful message if missing."""
    path = TEMPLATES_ROOT / f"v{version}"
    if not path.is_dir():
        raise RuntimeError(
            f"No templates/v{version}/ for agy v{version}. Dump originals with "
            f"`python prompt_templates.py --dump templates/v{version}/stock --binary <exe>` and add prompt_overrides.json."
        )
    return path


def stock_digest(content: bytes) -> str:
    return hashlib.sha256(content).hexdigest()


def resolve_overrides(
    data: bytes | bytearray, pe: PEInfo, version: str, strict: bool = False
) -> list[Override]:
    """Resolve system_prompts overrides for `version`, enforcing stock SHA-256 in `strict` mode."""
    root = version_dir(version)
    desired_dir = root / "system_prompts"
    manifest = root / "prompt_overrides.json"
    if not manifest.is_file() or not desired_dir.is_dir():
        raise RuntimeError(f"Incomplete prompt package in {root}: need prompt_overrides.json and system_prompts/")
    entries = json.loads(manifest.read_text(encoding="utf-8")).get("templates")
    if not isinstance(entries, dict) or not entries:
        raise RuntimeError(f"No prompt overrides declared in {manifest}")
    files = sorted(p.relative_to(desired_dir).as_posix() for p in desired_dir.rglob("*.tmpl"))
    if missing := sorted(
        n for n in files if not entries.get(n, {}).get("reason") or not entries.get(n, {}).get("stock_sha256")
    ):
        raise RuntimeError(f"Changed templates need `reason` and `stock_sha256` in {manifest}: {missing}")
    if stale := sorted(set(entries) - set(files)):
        raise RuntimeError(f"{manifest} lists templates that system_prompts/ does not change: {stale}")

    overrides: list[Override] = []
    for name in files:
        desired = (desired_dir / name).read_bytes().replace(b"\r\n", b"\n")
        slot = find_template(data, pe, name)
        is_stock = stock_digest(slot.content) == entries[name]["stock_sha256"]
        if strict and not is_stock:
            raise RuntimeError(
                f"{name}: Google's template digest does not match stock_sha256 in {manifest}"
            )
        patched = fill_slot(name, desired.rstrip(b"\n"), len(slot.content))
        action = "blank" if not desired.strip() else "replace"
        overrides.append(Override(name, action, slot, patched, slot.content if is_stock else None))
    return overrides


def main() -> int:
    ap = argparse.ArgumentParser(description="Print or dump embedded prompt templates from Windows agy PE.")
    ap.add_argument("name", nargs="?", help="Template name under system_prompts/, e.g. identity.tmpl")
    ap.add_argument("--dump", type=pathlib.Path, metavar="DIR", help="Write every embedded template to DIR")
    ap.add_argument("--digest", action="store_true", help="Print stock_sha256 of the named template")
    ap.add_argument("--binary", type=pathlib.Path, required=True, help="Path to antigravity-cli.exe")
    args = ap.parse_args()

    data = args.binary.read_bytes()
    pe = parse_pe(data)
    if args.dump:
        for slot in iter_templates(data, pe):
            dest = args.dump / slot.name
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(slot.content)
            print(f"{len(slot.content):6,}  {slot.name}")
    elif args.name and args.digest:
        print(stock_digest(find_template(data, pe, args.name).content))
    elif args.name:
        sys.stdout.buffer.write(find_template(data, pe, args.name).content)
    else:
        ap.error("Provide a template name or --dump DIR")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
