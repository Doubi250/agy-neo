#!/usr/bin/env python3
"""Mach-O Go __lrodata_gopcln symbol, call-graph, and string literal inspector for agy (darwin/arm64).

Eliminates ad-hoc binary scraping by parsing the Go 1.20+ pclntab directly to:
  1. List matching Go function symbols with virtual addresses, file offsets, and byte sizes.
  2. Decode direct ARM64 `BL` call targets (`--calls`).
  3. Extract Go string literals loaded via `ADRP + ADD` (+ optional `MOV #len`) pairs (`--strings`).
  4. Inspect live palette and style layouts and their patch sites (`--styles`).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import re
import struct
import sys
from typing import NamedTuple


VM_BASE = 0x100000000
MH_MAGIC_64 = 0xFEEDFACF
LC_SEGMENT_64 = 0x19
GOPCLN_MAGIC_120 = 0xFFFFFFF1
DEFAULT_BINARY = pathlib.Path.home() / ".local/bin/agy-bin"
CACHE_DIR = pathlib.Path(__file__).resolve().parent / ".cache"


class Section(NamedTuple):
    name: str
    addr: int
    size: int
    offset: int


class GoFunc(NamedTuple):
    name: str
    va: int
    file_off: int
    size: int


def parse_macho_sections(data: bytes | memoryview) -> list[Section]:
    magic, _, _, _, ncmds, _, _, _ = struct.unpack_from("<IIIIIIII", data, 0)
    if magic != MH_MAGIC_64:
        raise RuntimeError(f"Not a 64-bit Mach-O binary (magic={hex(magic)})")

    pos = 32
    sections: list[Section] = []
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from("<II", data, pos)
        if cmd == LC_SEGMENT_64:
            nsects = struct.unpack_from("<I", data, pos + 64)[0]
            sect_pos = pos + 72
            for _ in range(nsects):
                sectname = bytes(data[sect_pos : sect_pos + 16]).rstrip(b"\x00").decode("ascii", "replace")
                addr, size, offset = struct.unpack_from("<QQI", data, sect_pos + 32)
                sections.append(Section(sectname, addr, size, offset))
                sect_pos += 80
        pos += cmdsize
    return sections


def va_to_foff(sections: list[Section], va: int) -> int | None:
    for s in sections:
        if s.addr <= va < s.addr + s.size:
            return s.offset + (va - s.addr)
    return None


def parse_gopclntab(data: bytes) -> tuple[list[Section], list[GoFunc], dict[int, str]]:
    sections = parse_macho_sections(data)
    hdr_hash = hashlib.blake2b(data[:4096], digest_size=8).hexdigest()
    cache_file = CACHE_DIR / f"pclntab-{len(data)}-{hdr_hash}.json"
    if cache_file.exists():
        try:
            raw_funcs = json.loads(cache_file.read_text())
            funcs = [GoFunc(name=n, va=va, file_off=fo, size=sz) for n, va, fo, sz in raw_funcs]
            addr_to_name = {f.va: f.name for f in funcs}
            return sections, funcs, addr_to_name
        except Exception:
            pass

    text_sec = next((s for s in sections if s.name == "__text"), None)
    pcln_sec = next((s for s in sections if s.name in ("__lrodata_gopcln", "__gopclntab")), None)
    if text_sec is None or pcln_sec is None:
        raise RuntimeError("Missing __text or __lrodata_gopcln section")

    gopcln_off = pcln_sec.offset
    magic = struct.unpack_from("<I", data, gopcln_off)[0]
    if magic != GOPCLN_MAGIC_120:
        raise RuntimeError(f"Unsupported Go pclntab magic: {hex(magic)}")

    nfunctab = struct.unpack_from("<Q", data, gopcln_off + 8)[0]
    text_start = struct.unpack_from("<Q", data, gopcln_off + 24)[0] or text_sec.addr
    funcnametab_off = gopcln_off + struct.unpack_from("<Q", data, gopcln_off + 32)[0]
    functab_off = gopcln_off + struct.unpack_from("<Q", data, gopcln_off + 64)[0]
    text_file_base = text_sec.offset

    funcs = []
    addr_to_name = {}

    for i in range(nfunctab):
        entry_off, fdata_off = struct.unpack_from("<II", data, functab_off + i * 8)
        name_rel = struct.unpack_from("<i", data, functab_off + fdata_off + 4)[0]
        name_start = funcnametab_off + name_rel
        name_end = data.find(b"\x00", name_start)
        name = data[name_start:name_end].decode("utf-8", "replace")
        next_entry_off = struct.unpack_from("<I", data, functab_off + (i + 1) * 8)[0]
        va = text_start + entry_off
        size = next_entry_off - entry_off
        fn = GoFunc(name=name, va=va, file_off=text_file_base + entry_off, size=size)
        funcs.append(fn)
        addr_to_name[va] = name

    try:
        CACHE_DIR.mkdir(parents=True, exist_ok=True)
        tmp = cache_file.with_suffix(".tmp")
        tmp.write_text(json.dumps([[f.name, f.va, f.file_off, f.size] for f in funcs]))
        tmp.replace(cache_file)
    except Exception:
        pass

    return sections, funcs, addr_to_name


def extract_calls_and_strings(
    data: bytes,
    sections: list[Section],
    fn: GoFunc,
    addr_to_name: dict[int, str],
) -> tuple[list[str], list[tuple[int, str]]]:
    code = data[fn.file_off : fn.file_off + fn.size]
    calls: list[str] = []
    strings_out: list[tuple[int, str]] = []

    n_insns = len(code) // 4
    insns = struct.unpack_from(f"<{n_insns}I", code, 0)

    for idx, insn in enumerate(insns):
        pc = fn.va + idx * 4
        # Direct BL instruction
        if (insn & 0xFC000000) == 0x94000000:
            imm26 = insn & 0x03FFFFFF
            if imm26 & (1 << 25):
                imm26 -= 1 << 26
            callee = pc + (imm26 << 2)
            cname = addr_to_name.get(callee)
            if cname and not cname.startswith("runtime."):
                calls.append(cname)

        # ADRP + ADD pair (Go string or slice literal pointer load)
        if (insn & 0x9F000000) == 0x90000000 and idx + 1 < n_insns:
            insn2 = insns[idx + 1]
            rd1 = insn & 0x1F
            rd2 = insn2 & 0x1F
            rn2 = (insn2 >> 5) & 0x1F
            if (insn2 & 0xFF800000) == 0x91000000 and rd1 == rn2:
                immlo = (insn >> 29) & 0x3
                immhi = (insn >> 5) & 0x7FFFF
                imm = (immhi << 2) | immlo
                if imm & (1 << 20):
                    imm -= 1 << 21
                page = (pc & ~0xFFF) + (imm << 12)
                add_imm = (insn2 >> 10) & 0xFFF
                if (insn2 >> 22) & 1:
                    add_imm <<= 12
                target_va = page + add_imm
                foff = va_to_foff(sections, target_va)
                if foff is None:
                    continue

                # Look in neighboring instructions for `MOVZ reg, #len` (0xD2800000)
                explicit_len: int | None = None
                for k in list(range(idx + 2, min(idx + 6, n_insns))) + list(range(max(0, idx - 2), idx)):
                    ik = insns[k]
                    if (ik & 0xFF800000) == 0xD2800000 and ((ik >> 21) & 0x3) == 0:
                        cand = (ik >> 5) & 0xFFFF
                        if 1 <= cand <= 240:
                            explicit_len = cand
                            break

                length = explicit_len or 48
                if 0 <= foff <= len(data) - length:
                    raw = data[foff : foff + length]
                    if explicit_len is not None:
                        if all(32 <= b < 127 or b in (9, 10, 13) for b in raw):
                            strings_out.append((pc, raw.decode("ascii")))
                    else:
                        ascii_run = bytearray()
                        for b in raw:
                            if 32 <= b < 127:
                                ascii_run.append(b)
                            else:
                                break
                        if len(ascii_run) >= 4:
                            strings_out.append((pc, ascii_run.decode("ascii")))

    return list(dict.fromkeys(calls)), strings_out


def dump_tui_styles_and_palette(data: bytes) -> bool:
    """Read Go field names and offsets even when an upstream code anchor has moved."""
    from agy_patch.asm import _go_struct_type, _read_abi_name, _section_file_bounds
    from agy_patch.ops import site_state
    from agy_patch.registry import GROUP_SPECS
    from agy_patch.symbols import locate_symbols, require_symbols

    types_base, _ = _section_file_bounds(data, "__DATA_CONST", "__go_type")
    complete = True
    palette = {}
    for name in ("types.SchemeColors", "render.Styles"):
        try:
            _, size, _, fields = _go_struct_type(data, "*" + name, types_base)
        except RuntimeError as exc:
            print(f"{name} unavailable: {exc}", file=sys.stderr)
            complete = False
            continue
        if name == "types.SchemeColors":
            palette = {off: field for _, field, _, _, off in fields}
        print(f"=== {name} ({len(fields)} fields, {size} bytes) ===")
        print(f"{'Index':<7} {'Offset':<10} {'Bytes':>6}  {'Type':<24} Field")
        for index, (_, field, _, type_va, offset) in enumerate(fields):
            desc = type_va - VM_BASE
            field_size = struct.unpack_from("<Q", data, desc)[0]
            name_off = struct.unpack_from("<i", data, desc + 40)[0]
            _, field_type, _ = _read_abi_name(data, types_base + name_off)
            if data[desc + 20] & 2:  # abi.TFlagExtraStar
                field_type = field_type.removeprefix("*")
            print(f"{index:<7} +{offset:#06x}    {field_size:>6}  {field_type:<24} {field}")
        print()

    # The palette initializer, style copies and inline-code loads have all changed
    # across releases. Use the same validated instruction patterns as the patcher.
    funcs = locate_symbols(data)
    spec = next(spec for spec in GROUP_SPECS if spec.name == "palette-typography")
    try:
        require_symbols(funcs, spec.required, spec.any_of)
        pre, post, _, _ = spec.resolve(data, funcs, {}, "", False)
    except (RuntimeError, KeyError) as exc:
        print(f"Palette and typography sites unavailable: {exc}", file=sys.stderr)
        return False

    print("=== Terminal palette, typography and Glamour inline code ===")
    gs = funcs.get("glamourStyle") or funcs["glamourStyleForScheme"]
    print("Descriptions show patch intent. Runtime colors outside these sites are not inferred.")
    print(f"{'Site VA':<14} {'State':<12} Patch")
    for site in (*pre, *post):
        state = site_state(data, site)
        if state not in ("unpatched", "patched"):
            complete = False
        description = site.name
        if gs[0] <= site.offset < gs[1] and state in ("unpatched", "patched"):
            # Both supported Glamour layouts use these SchemeColors offsets.
            slot = 0x20 if state == "unpatched" else 0xD0
            description = f"{description.partition(' uses palette')[0]} reads +{slot:#05x} ({palette.get(slot, 'unknown')})"
        print(f"{site.va:<#14x} {state:<12} {description}")
    return complete


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=pathlib.Path, default=DEFAULT_BINARY, help="Path to agy binary")
    parser.add_argument("-m", "--match", help="Substring to match against Go function symbol names")
    parser.add_argument("--calls", action="store_true", help="Print direct BL call targets inside matched functions")
    parser.add_argument("--strings", action="store_true", help="Print decoded ADRP+ADD string literals inside matched functions")
    parser.add_argument("--dedup-strings", action="store_true", help="Deduplicate repeated string literals within a function")
    parser.add_argument("--styles", action="store_true", help="Show Go palette and style field layouts, including resolved Glamour patch sites")
    parser.add_argument("--limit", type=int, default=50, help="Maximum number of matched functions to display (default: 50)")
    args = parser.parse_args()

    data = args.binary.read_bytes()
    if args.styles:
        try:
            return 0 if dump_tui_styles_and_palette(data) else 1
        except (RuntimeError, struct.error, IndexError) as exc:
            print(f"Style metadata unavailable: {exc}", file=sys.stderr)
            return 1

    sections, funcs, addr_to_name = parse_gopclntab(data)
    if not args.match:
        parser.error("either --match (-m) or --styles is required")

    pattern = re.compile(args.match, re.IGNORECASE)
    matched = [f for f in funcs if pattern.search(f.name)]
    print(f"Matched {len(matched)} function(s) for {args.match!r} in {args.binary}:")

    for fn in matched[: args.limit]:
        print(f"\n=== {fn.name} @ {hex(fn.va)} (off {hex(fn.file_off)}, {fn.size}B) ===")
        if args.calls or args.strings:
            calls, strs = extract_calls_and_strings(data, sections, fn, addr_to_name)
            if args.calls and calls:
                print("  Calls:")
                for c in calls:
                    print(f"    -> {c}")
            if args.strings and strs:
                print("  Strings:")
                seen: set[str] = set()
                for pc, s in strs:
                    if not args.dedup_strings or s not in seen:
                        seen.add(s)
                        print(f"    [{hex(pc)}] {s!r}")

    if len(matched) > args.limit:
        print(f"\n... ({len(matched) - args.limit} more matched; pass --limit to increase)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
