"""Dead `halloween.paint` cave allocator and Halloween logo slice helpers for Windows PE32+."""

from __future__ import annotations

import struct

from .pe import PEInfo

ELAPSED_DATA_BUDGET = 0x540
GAP_LEAF_ROOM = 0x70
LIGHT_LEAF_ROOM = 0xD0
VERB_LEAF_ROOM = 0x60
ELAPSED_CODE_ROOM = 0x260
STB_LEAF_ROOM = 0x40
COLOR_SCHEME_LEAF_ROOM = 0x60
CODE_THEME_LEAF_ROOM = 0x120
AUTO_COMPACT_LEAF_ROOM = 0x20


def paint_cave_layout(funcs: dict[str, tuple[int, int]], gemini_len: int) -> dict[str, int]:
    """Allocate non-overlapping data and executable leaf slots inside dead `halloween.paint`."""
    paint_start, paint_end = funcs["halloweenPaint"]
    elapsed_data = (paint_start + gemini_len + 15) & ~0xF
    gap_leaf = (elapsed_data + ELAPSED_DATA_BUDGET + 15) & ~0xF
    light_detour = (gap_leaf + GAP_LEAF_ROOM + 15) & ~0xF
    verb_leaf = (light_detour + LIGHT_LEAF_ROOM + 15) & ~0xF
    elapsed_code = (verb_leaf + VERB_LEAF_ROOM + 15) & ~0xF
    stb_leaf = (elapsed_code + ELAPSED_CODE_ROOM + 15) & ~0xF
    color_scheme_leaf = (stb_leaf + STB_LEAF_ROOM + 15) & ~0xF
    code_theme_leaf = (color_scheme_leaf + COLOR_SCHEME_LEAF_ROOM + 15) & ~0xF
    auto_compact_leaf = (code_theme_leaf + CODE_THEME_LEAF_ROOM + 15) & ~0xF
    end = auto_compact_leaf + AUTO_COMPACT_LEAF_ROOM
    if end > paint_end:
        raise RuntimeError(
            f"halloween.paint has {paint_end - paint_start}B; layout needs {end - paint_start}B"
        )
    return {
        "paint_start": paint_start,
        "paint_end": paint_end,
        "elapsed_data": elapsed_data,
        "gap_leaf": gap_leaf,
        "light_detour": light_detour,
        "verb_leaf": verb_leaf,
        "elapsed_code": elapsed_code,
        "stb_leaf": stb_leaf,
        "color_scheme_leaf": color_scheme_leaf,
        "code_theme_leaf": code_theme_leaf,
        "auto_compact_leaf": auto_compact_leaf,
    }


def halloween_logo_slices(
    data: bytes | bytearray, pe: PEInfo, funcs: dict[str, tuple[int, int]]
) -> list[tuple[int, int, int]]:
    """Return Halloween's two adjacent 14-row logo `[]string` slices as `[(ptr_va, len, hdr_va), ...]`."""
    hi_start, hi_end = funcs["halloweenInit"]
    rows: list[tuple[int, int, int]] = []
    seen_ptrs: set[int] = set()
    for off in range(hi_start, hi_end - 6):
        if data[off] in (0x48, 0x4C) and data[off + 1] == 0x8B and (data[off + 2] & 0xC7) == 0x05:
            tva = pe.off_to_va(off + 7) + struct.unpack_from("<i", data, off + 3)[0]
            toff = pe.try_va_to_off(tva)
            if toff is None or toff + 24 > len(data):
                continue
            ptr, n, cap = struct.unpack_from("<QQQ", data, toff)
            if n == cap == 14 and pe.try_va_to_off(ptr) is not None and ptr not in seen_ptrs:
                seen_ptrs.add(ptr)
                rows.append((ptr, n, tva))
    rows.sort()
    if len(rows) != 2 or rows[0][0] + 16 * rows[0][1] != rows[1][0]:
        raise RuntimeError(f"halloween.init: expected two adjacent 14-row logo tables, found {rows}")
    return rows
