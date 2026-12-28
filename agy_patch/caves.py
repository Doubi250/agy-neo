"""Shared dead-Halloween executable leaf slots, pclntab runtime guards, and logo data-slot helpers.

Starting in v1.5.31, `__TEXT` grew past 190 MiB so the `__TEXT` tail fill exceeded ARM64's +-128 MiB
direct `b`/`bl` branch range from `__text` callers (`quick.Highlight` reached 128.07 MiB). All six
pure-leaf detours (1,488B reserved) now share dead `halloween.renderLogoWith` (2,128B inside `__text`,
2-6 MiB from every caller), with `abi.FuncFlagAsm | abi.FuncFlagTopFrame` (0x05) set on its pclntab
`_func.flag` so `runtime.isAsyncSafePoint` never async-preempts inside the cave and
`runtime.(*unwinder).resolveInternal` stops `SIGPROF` stack unwinding cleanly without walking its
stale `pcsp` frame size.
"""

from __future__ import annotations

import struct

from .asm import GOPCLN_MAGIC_120, LC_SEGMENT_64, MH_MAGIC_64, VM_BASE, _section_file_bounds, _slice_loads

ELAPSED_CODE = 0x1E0         # executable leaf detours + effort matcher in halloween.renderLogoWith
LIGHT_LEAF_ROOM = 0x80       # bytes Site #49h's leaf may take before Site #50i's detours
GAP_LEAF_ROOM = 0x40         # bytes Site #49k's leaf may take before Site #49h's
CODE_THEME_LEAF_ROOM = 0xE0  # bytes Site #58b's adaptive light/dark code-theme leaves take before Site #49k's
AUTO_COMPACT_LEAF_ROOM = 0xB0  # bytes Site #7e's auto-compact + TUI preset override leaves take before Site #58b's
CTX_UI_LEAF_ROOM = 0x1A0     # bytes interactive TUI context-window selector leaves take before Site #7e's

CTX_UI_DATA_ROOM = 0xE0      # bytes TUI context-window selector read-only strings reserve at the end of halloween.paint

FUNC_FLAG_OFFSET = 0x29      # offset of `flag` uint8 inside Go 1.20+ runtime._func
FUNC_FLAG_TOP_FRAME = 0x01   # internal/abi.FuncFlagTopFrame (bit 0): terminates stack unwinding
FUNC_FLAG_ASM = 0x04         # internal/abi.FuncFlagAsm (bit 2): disables async preemption
FUNC_FLAG_CAVE = FUNC_FLAG_ASM | FUNC_FLAG_TOP_FRAME


def _leaf_cave_bounds(funcs: dict[str, tuple[int, int]]) -> tuple[int, int]:
    """File offsets [start, end) of dead `halloween.renderLogoWith` in `__TEXT,__text`."""
    return funcs["halloweenRenderLogoWith"]


def _elapsed_base(funcs: dict[str, tuple[int, int]]) -> int:
    """File offset of Site #50i's executable leaf detours at the end of `halloween.renderLogoWith`."""
    start, end = _leaf_cave_bounds(funcs)
    base = (end - ELAPSED_CODE) & ~0xF
    if base < start:
        raise RuntimeError(
            f"halloween.renderLogoWith ({end - start}B) has no room for elapsedSuffix's {ELAPSED_CODE}B detours"
        )
    return base


def _light_detour_base(funcs: dict[str, tuple[int, int]]) -> int:
    """File offset of Site #49h's stage-color leaf, before Site #50i's detours."""
    start, _ = _leaf_cave_bounds(funcs)
    base = (_elapsed_base(funcs) - LIGHT_LEAF_ROOM) & ~0xF
    if base < start:
        raise RuntimeError("halloween.renderLogoWith has no room for the stage-color leaf")
    return base


def _gap_leaf_base(funcs: dict[str, tuple[int, int]]) -> int:
    """File offset of Site #49k's leaf, before Site #49h's stage-color leaf."""
    start, _ = _leaf_cave_bounds(funcs)
    base = (_light_detour_base(funcs) - GAP_LEAF_ROOM) & ~0xF
    if base < start:
        raise RuntimeError("halloween.renderLogoWith has no room for the pending gap's leaf")
    return base


def _code_theme_leaf_base(funcs: dict[str, tuple[int, int]]) -> int:
    """File offset of Site #58b's adaptive light/dark code-theme leaves, before Site #49k's."""
    start, _ = _leaf_cave_bounds(funcs)
    base = (_gap_leaf_base(funcs) - CODE_THEME_LEAF_ROOM) & ~0xF
    if base < start:
        raise RuntimeError("halloween.renderLogoWith has no room for the adaptive code-theme leaves")
    return base


def _auto_compact_leaf_base(funcs: dict[str, tuple[int, int]]) -> int:
    """File offset of Site #7e's auto-compact override leaf, before Site #58b's."""
    start, _ = _leaf_cave_bounds(funcs)
    base = (_code_theme_leaf_base(funcs) - AUTO_COMPACT_LEAF_ROOM) & ~0xF
    if base < start:
        raise RuntimeError("halloween.renderLogoWith has no room for the auto-compact leaf")
    return base


def _ctx_ui_leaf_base(funcs: dict[str, tuple[int, int]]) -> int:
    """File offset of the TUI context-window selector leaves, before Site #7e's."""
    start, _ = _leaf_cave_bounds(funcs)
    base = (_auto_compact_leaf_base(funcs) - CTX_UI_LEAF_ROOM) & ~0xF
    if base < start:
        raise RuntimeError("halloween.renderLogoWith has no room for the context-window selector leaves")
    return base


def _ctx_ui_data_base(funcs: dict[str, tuple[int, int]]) -> int:
    """File offset of TUI context-window selector strings at the tail of dead `halloween.paint`."""
    start, end = funcs["halloweenPaint"]
    base = (end - CTX_UI_DATA_ROOM) & ~0x7
    if base < start:
        raise RuntimeError("halloween.paint has no room for context-window selector strings")
    return base


def _gopcln_section_bounds(data: bytes | bytearray) -> tuple[int, int]:
    """Locate `__lrodata_gopcln` or `__gopclntab` across any 64-bit Mach-O segment."""
    if len(data) < 32 or struct.unpack_from("<I", data, 0)[0] != MH_MAGIC_64:
        raise RuntimeError("Not a 64-bit Mach-O binary")
    pos = 32
    for _ in range(struct.unpack_from("<I", data, 16)[0]):
        cmd, cmdsize = struct.unpack_from("<II", data, pos)
        if cmd == LC_SEGMENT_64:
            for i in range(struct.unpack_from("<I", data, pos + 64)[0]):
                sp = pos + 72 + i * 80
                sname = bytes(data[sp : sp + 16]).rstrip(b"\x00")
                if sname in (b"__lrodata_gopcln", b"__gopclntab"):
                    _, size, off = struct.unpack_from("<QQI", data, sp + 32)
                    if off > 0 and size > 0 and off + size <= len(data):
                        return off, off + size
        pos += cmdsize
    raise RuntimeError("Mach-O __lrodata_gopcln / __gopclntab section not found")


def _pclntab_func_flag_offset(
    data: bytes | bytearray,
    func_start: int,
    asp_bounds: tuple[int, int],
    unwinder_bounds: tuple[int, int],
) -> int:
    """Return the file offset of `_func.flag` in Go pclntab for `func_start`.

    Verifies both Go runtime ABI guards so a future `_func.flag` layout or bit-mask change fails
    loudly at resolution time:
    1. `runtime.isAsyncSafePoint` checks `ldrb wR, [xM, #0x29]; tbnz wR, #2, ...` (`FuncFlagAsm`).
    2. `runtime.(*unwinder).resolveInternal` loads `_func.flag` at `+0x29` and checks bit 0
       (`FuncFlagTopFrame`) with `tbz wR, #0, skip; str xzr, [xU, #0x20]` to zero `frame.lr`.
    """
    word = lambda o: struct.unpack_from("<I", data, o)[0]
    flag_ldrb = 0x39400000 | (FUNC_FLAG_OFFSET << 10)

    asp_hits = [
        o
        for o in range(asp_bounds[0], asp_bounds[1] - 4, 4)
        if (word(o) & 0xFFFFFC00) == flag_ldrb
        and (word(o + 4) & 0xFFF8001F) == (0x37100000 | (word(o) & 0x1F))
    ]
    if len(asp_hits) != 1:
        raise RuntimeError(
            f"runtime.isAsyncSafePoint: expected 1 FuncFlagAsm check at +0x{FUNC_FLAG_OFFSET:x} bit 2, found {len(asp_hits)}"
        )

    unw_flag_loads = [
        o for o in range(unwinder_bounds[0], unwinder_bounds[1], 4) if (word(o) & 0xFFFFFC00) == flag_ldrb
    ]
    unw_top_checks = [
        o
        for o in range(unwinder_bounds[0], unwinder_bounds[1] - 12, 4)
        if (word(o) & 0xFFF80000) == 0x36000000  # tbz wR, #0, o+12 (FuncFlagTopFrame)
        and (word(o + 4) & 0xFFFFFC1F) == 0xF900101F  # str xzr, [xU, #0x20] (frame.lr = 0)
        and (word(o + 8) >> 26) == 0x05  # b done
        and (word(o + 12) & 0xFFF8001F) == (0x36080000 | (word(o) & 0x1F))  # tbz wR, #1, ... (FuncFlagSPWrite)
    ]
    if not unw_flag_loads or len(unw_top_checks) != 1:
        raise RuntimeError(
            f"runtime.(*unwinder).resolveInternal: expected _func.flag (+0x{FUNC_FLAG_OFFSET:x}) load and 1 FuncFlagTopFrame lr-zero check, "
            f"found loads={len(unw_flag_loads)} checks={len(unw_top_checks)}"
        )

    text_off, _ = _section_file_bounds(data, "__TEXT", "__text")
    pcln_off, pcln_end = _gopcln_section_bounds(data)
    if pcln_off + 72 > pcln_end or struct.unpack_from("<I", data, pcln_off)[0] != GOPCLN_MAGIC_120:
        raise RuntimeError("Unsupported or truncated Go pclntab header while locating _func.flag")

    nfunctab = struct.unpack_from("<Q", data, pcln_off + 8)[0]
    text_start = struct.unpack_from("<Q", data, pcln_off + 24)[0] or (VM_BASE + text_off)
    functab_off = pcln_off + struct.unpack_from("<Q", data, pcln_off + 64)[0]
    if nfunctab == 0 or functab_off < pcln_off or functab_off + (nfunctab + 1) * 8 > pcln_end:
        raise RuntimeError("Go pclntab functab extends past section end")

    target_rel = VM_BASE + func_start - text_start
    if target_rel < 0:
        raise RuntimeError(f"Function {hex(VM_BASE + func_start)} precedes pclntab textStart {hex(text_start)}")
    lo, hi = 0, nfunctab - 1
    while lo <= hi:
        mid = (lo + hi) // 2
        entry_rel, info_rel = struct.unpack_from("<II", data, functab_off + mid * 8)
        if entry_rel == target_rel:
            fi = functab_off + info_rel
            if fi + FUNC_FLAG_OFFSET >= pcln_end or struct.unpack_from("<I", data, fi)[0] != entry_rel:
                raise RuntimeError(f"Malformed pclntab _func record for {hex(VM_BASE + func_start)}")
            flag_off = fi + FUNC_FLAG_OFFSET
            if data[flag_off] not in (0x00, FUNC_FLAG_CAVE):
                raise RuntimeError(
                    f"Unexpected _func.flag {data[flag_off]:#x} for {hex(VM_BASE + func_start)}"
                )
            return flag_off
        if entry_rel < target_rel:
            lo = mid + 1
        else:
            hi = mid - 1
    raise RuntimeError(f"Function {hex(VM_BASE + func_start)} not found in pclntab functab")


def _halloween_logo_slices(data: bytes | bytearray, funcs: dict[str, tuple[int, int]]) -> list[tuple[int, int, int]]:
    """Return Halloween's two adjacent 14-row logo `[]string` slices as `[(ptr_va, len, hdr_va), ...]`."""
    rows: list[tuple[int, int, int]] = []
    seen_ptrs: set[int] = set()
    for _, va in _slice_loads(data, funcs["halloweenInit"]):
        ptr, n, cap = struct.unpack_from("<QQQ", data, va - VM_BASE)
        if n == cap == 14 and VM_BASE < ptr < VM_BASE + len(data) and ptr not in seen_ptrs:
            seen_ptrs.add(ptr)
            rows.append((ptr, n, va))
    rows.sort()
    if len(rows) != 2 or rows[0][0] + 16 * rows[0][1] != rows[1][0]:
        raise RuntimeError(f"halloween.init: expected two adjacent 14-row logo tables, found {rows}")
    return rows


def _ctx_state_vas(data: bytes | bytearray, funcs: dict[str, tuple[int, int]]) -> tuple[int, int]:
    """Return `(env_seed_va, ctx_choice_va)` inside the dead 14-row logo slice header's cap high bytes.

    Bytes `+21` (`env_seed`, 0..4) and `+22` (`ctx_choice`, 0..4) sit beside `bar-color` (`+23`)
    in `__DATA,__data`, are zero-initialized at startup (`cap == 14`), and are non-pointer bytes
    ignored by Go's garbage collector.
    """
    hdr_va = _halloween_logo_slices(data, funcs)[0][2]
    return hdr_va + 21, hdr_va + 22
