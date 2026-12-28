"""Dead `halloween.paint` cave allocator, pclntab runtime guards, and Halloween logo slice helpers for Windows PE32+."""

from __future__ import annotations

import struct

from agy_patch.caves import (
    FUNC_FLAG_ASM,
    FUNC_FLAG_CAVE,
    FUNC_FLAG_OFFSET,
    FUNC_FLAG_TOP_FRAME,
)

from . import disasm
from .pe import GOPCLN_MAGIC_120, PEInfo

ELAPSED_DATA_BUDGET = 0x540
GAP_LEAF_ROOM = 0x70
LIGHT_LEAF_ROOM = 0xD0
VERB_LEAF_ROOM = 0x60
ELAPSED_CODE_ROOM = 0x200
RUP_LEAF_ROOM = 0x60
STB_LEAF_ROOM = 0x40
COLOR_SCHEME_LEAF_ROOM = 0x60
CODE_THEME_LEAF_ROOM = 0x120
AUTO_COMPACT_LEAF_ROOM = 0xC0
CTX_UI_DATA_ROOM = 0x100
CTX_UI_LEAF_ROOM = 0x200


def paint_cave_layout(funcs: dict[str, tuple[int, int]], gemini_len: int) -> dict[str, int]:
    """Allocate non-overlapping data and executable leaf slots inside dead `halloween.paint`."""
    paint_start, paint_end = funcs["halloweenPaint"]
    elapsed_data = (paint_start + gemini_len + 15) & ~0xF
    gap_leaf = (elapsed_data + ELAPSED_DATA_BUDGET + 15) & ~0xF
    light_detour = (gap_leaf + GAP_LEAF_ROOM + 15) & ~0xF
    verb_leaf = (light_detour + LIGHT_LEAF_ROOM + 15) & ~0xF
    elapsed_code = (verb_leaf + VERB_LEAF_ROOM + 15) & ~0xF
    rup_leaf = (elapsed_code + ELAPSED_CODE_ROOM + 15) & ~0xF
    stb_leaf = (rup_leaf + RUP_LEAF_ROOM + 15) & ~0xF
    color_scheme_leaf = (stb_leaf + STB_LEAF_ROOM + 15) & ~0xF
    code_theme_leaf = (color_scheme_leaf + COLOR_SCHEME_LEAF_ROOM + 15) & ~0xF
    end = code_theme_leaf + CODE_THEME_LEAF_ROOM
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
        "rup_leaf": rup_leaf,
        "stb_leaf": stb_leaf,
        "color_scheme_leaf": color_scheme_leaf,
        "code_theme_leaf": code_theme_leaf,
    }


def render_logo_cave_layout(funcs: dict[str, tuple[int, int]]) -> dict[str, int]:
    """Allocate non-overlapping data and executable leaf slots inside dead `halloween.renderLogoWith`."""
    start, end = funcs["halloweenRenderLogoWith"]
    ctx_ui_data = (end - CTX_UI_DATA_ROOM) & ~0xF
    ctx_ui_leaf = (ctx_ui_data - CTX_UI_LEAF_ROOM) & ~0xF
    auto_compact_leaf = (ctx_ui_leaf - AUTO_COMPACT_LEAF_ROOM) & ~0xF
    if auto_compact_leaf < start:
        raise RuntimeError(
            f"halloween.renderLogoWith has {end - start}B; context-window cave needs {end - auto_compact_leaf}B"
        )
    return {
        "logo_start": start,
        "logo_end": end,
        "auto_compact_leaf": auto_compact_leaf,
        "ctx_ui_leaf": ctx_ui_leaf,
        "ctx_ui_data": ctx_ui_data,
    }


def _match_flag_movzx_bytes(data: bytes | bytearray, off: int, end: int) -> int | None:
    """Match `[REX] 0F B6 <mod=01, rm!=4> <FUNC_FLAG_OFFSET>` at `off`; return instruction length."""
    p = off
    if p < end and 0x40 <= data[p] <= 0x4F:
        p += 1
    if p + 4 > end:
        return None
    if data[p] == 0x0F and data[p + 1] == 0xB6 and 0x40 <= data[p + 2] < 0x80 and (data[p + 2] & 7) != 4:
        if data[p + 3] == FUNC_FLAG_OFFSET:
            return (p + 4) - off
    return None


def _match_test_r8_imm_bytes(data: bytes | bytearray, off: int, end: int, imm: int) -> tuple[int, bytes] | None:
    """Match `test r8, imm` at `off`; return `(length, opcode_prefix_without_imm)`."""
    if off + 2 <= end and data[off] == 0xA8 and data[off + 1] == imm:
        return 2, b"\xa8"
    p = off
    if p < end and 0x40 <= data[p] <= 0x4F:
        p += 1
    if p + 3 <= end and data[p] == 0xF6 and 0xC0 <= data[p + 1] <= 0xC7 and data[p + 2] == imm:
        return (p + 3) - off, bytes(data[off : p + 2])
    return None


def _verify_runtime_flag_guards_iced(
    data: bytes | bytearray,
    pe: PEInfo,
    asp_bounds: tuple[int, int],
    unwinder_bounds: tuple[int, int],
) -> None:
    """Verify `_func.flag` ABI guards via `iced-x86` semantic decoding."""
    gpr32_to_8 = dict(zip(disasm.GPR32_REGS, disasm.GPR8_REGS))

    def _is_flag_load(insn: object) -> bool:
        return (
            insn.mnemonic == disasm.Mnemonic.MOVZX  # type: ignore[attr-defined]
            and insn.op0_kind == disasm.OpKind.REGISTER  # type: ignore[attr-defined]
            and insn.op0_register in gpr32_to_8  # type: ignore[attr-defined]
            and insn.op1_kind == disasm.OpKind.MEMORY  # type: ignore[attr-defined]
            and insn.memory_base in disasm.GPR64_REGS  # type: ignore[attr-defined]
            and insn.memory_index == disasm.Register.NONE  # type: ignore[attr-defined]
            and int(insn.memory_displacement) == FUNC_FLAG_OFFSET  # type: ignore[attr-defined]
        )

    def _is_test_imm(insn: object, imm: int) -> int | None:
        if (
            insn.mnemonic == disasm.Mnemonic.TEST  # type: ignore[attr-defined]
            and insn.op0_kind == disasm.OpKind.REGISTER  # type: ignore[attr-defined]
            and disasm.is_imm_op(insn.op1_kind)  # type: ignore[attr-defined]
            and int(insn.immediate(1)) == imm  # type: ignore[attr-defined]
        ):
            return int(insn.op0_register)  # type: ignore[attr-defined]
        return None

    asp_insns = [
        (off, insn) for off, insn in disasm.decode_function(data, pe, asp_bounds) if not disasm.is_nop_insn(insn)
    ]
    asp_hits = 0
    for i in range(len(asp_insns) - 2):
        _, ins0 = asp_insns[i]
        _, ins1 = asp_insns[i + 1]
        _, ins2 = asp_insns[i + 2]
        if _is_flag_load(ins0):
            test_reg = _is_test_imm(ins1, FUNC_FLAG_ASM)
            if (
                test_reg is not None
                and test_reg in (ins0.op0_register, gpr32_to_8[ins0.op0_register])
                and ins2.mnemonic == disasm.Mnemonic.JNE
            ):
                asp_hits += 1
    if asp_hits != 1:
        raise RuntimeError(
            f"runtime.isAsyncSafePoint: expected 1 FuncFlagAsm check at +0x{FUNC_FLAG_OFFSET:x} bit 2, found {asp_hits}"
        )

    unw_insns = [
        (off, insn) for off, insn in disasm.decode_function(data, pe, unwinder_bounds) if not disasm.is_nop_insn(insn)
    ]
    unw_flag_loads = sum(1 for _, insn in unw_insns if _is_flag_load(insn))
    unw_top_checks = 0
    for i in range(len(unw_insns) - 4):
        _, ins0 = unw_insns[i]
        _, ins1 = unw_insns[i + 1]
        _, ins2 = unw_insns[i + 2]
        _, ins3 = unw_insns[i + 3]
        off4, ins4 = unw_insns[i + 4]
        top_reg = _is_test_imm(ins0, FUNC_FLAG_TOP_FRAME)
        if top_reg is None:
            continue
        if (
            ins1.mnemonic == disasm.Mnemonic.JE
            and ins1.near_branch_target == pe.off_to_va(off4)
            and ins2.op0_kind == disasm.OpKind.MEMORY
            and ins2.memory_base in disasm.GPR64_REGS
            and ins2.memory_index == disasm.Register.NONE
            and int(ins2.memory_displacement) == 0x20
            and ins2.mnemonic in (disasm.Mnemonic.MOVQ, disasm.Mnemonic.MOV)
            and ins3.mnemonic == disasm.Mnemonic.JMP
            and _is_test_imm(ins4, 0x02) == top_reg
        ):
            unw_top_checks += 1
    if unw_flag_loads == 0 or unw_top_checks != 1:
        raise RuntimeError(
            f"runtime.(*unwinder).resolveInternal: expected _func.flag (+0x{FUNC_FLAG_OFFSET:x}) load and 1 FuncFlagTopFrame lr-zero check, "
            f"found loads={unw_flag_loads} checks={unw_top_checks}"
        )


def _verify_runtime_flag_guards_bytes(
    data: bytes | bytearray,
    asp_bounds: tuple[int, int],
    unwinder_bounds: tuple[int, int],
) -> None:
    """Pure-stdlib fallback verifying `_func.flag` ABI guards without `iced-x86`."""
    a0, a1 = asp_bounds
    asp_hits = 0
    for off in range(a0, a1 - 6):
        mlen = _match_flag_movzx_bytes(data, off, a1)
        if mlen is None:
            continue
        tmatch = _match_test_r8_imm_bytes(data, off + mlen, a1, FUNC_FLAG_ASM)
        if tmatch is None:
            continue
        j_off = off + mlen + tmatch[0]
        if j_off < a1 and (data[j_off] == 0x75 or (j_off + 1 < a1 and data[j_off : j_off + 2] == b"\x0f\x85")):
            asp_hits += 1
    if asp_hits != 1:
        raise RuntimeError(
            f"runtime.isAsyncSafePoint: expected 1 FuncFlagAsm check at +0x{FUNC_FLAG_OFFSET:x} bit 2, found {asp_hits}"
        )

    u0, u1 = unwinder_bounds
    unw_flag_loads = sum(1 for off in range(u0, u1 - 4) if _match_flag_movzx_bytes(data, off, u1) is not None)
    unw_top_checks = 0
    for off in range(u0, u1 - 12):
        t1 = _match_test_r8_imm_bytes(data, off, u1, FUNC_FLAG_TOP_FRAME)
        if t1 is None:
            continue
        tlen, tprefix = t1
        j_off = off + tlen
        if j_off + 2 >= u1 or data[j_off] != 0x74:
            continue
        rel = struct.unpack_from("<b", data, j_off + 1)[0]
        skip_off = j_off + 2 + rel
        if not (j_off + 6 <= skip_off <= u1 - tlen):
            continue
        body = bytes(data[j_off + 2 : skip_off])
        # Expect a store to `[base+0x20]` (`movq [reg+0x20], xmm15` or `mov qword [reg+0x20], 0`) followed by `jmp`
        has_lr_zero = (b"\x0f\xd6" in body and b"\x20" in body) or (b"\xc7" in body and b"\x20\x00\x00\x00\x00" in body)
        ends_with_jmp = (len(body) >= 2 and body[-2] == 0xEB) or (len(body) >= 5 and body[-5] == 0xE9)
        if not (has_lr_zero and ends_with_jmp):
            continue
        t2 = _match_test_r8_imm_bytes(data, skip_off, u1, 0x02)
        if t2 is not None and t2[1] == tprefix:
            unw_top_checks += 1
    if unw_flag_loads == 0 or unw_top_checks != 1:
        raise RuntimeError(
            f"runtime.(*unwinder).resolveInternal: expected _func.flag (+0x{FUNC_FLAG_OFFSET:x}) load and 1 FuncFlagTopFrame lr-zero check, "
            f"found loads={unw_flag_loads} checks={unw_top_checks}"
        )


def pclntab_func_flag_offset(
    data: bytes | bytearray,
    pe: PEInfo,
    func_start: int,
    asp_bounds: tuple[int, int],
    unwinder_bounds: tuple[int, int],
) -> int:
    """Return the file offset of `_func.flag` in Go pclntab for `func_start` after verifying runtime ABI guards.

    Verifies both Go runtime ABI guards so a future `_func.flag` layout or bit-mask change fails
    loudly at resolution time:
    1. `runtime.isAsyncSafePoint` loads `_func.flag` at `+0x29` and tests bit 2 (`FuncFlagAsm`).
    2. `runtime.(*unwinder).resolveInternal` loads `_func.flag` at `+0x29` and tests bit 0
       (`FuncFlagTopFrame`) to zero `frame.lr` at `[u+0x20]` before bit 1 (`FuncFlagSPWrite`).
    """
    if disasm.HAS_ICED_X86:
        _verify_runtime_flag_guards_iced(data, pe, asp_bounds, unwinder_bounds)
    else:
        _verify_runtime_flag_guards_bytes(data, asp_bounds, unwinder_bounds)

    rdata = pe.section(".rdata")
    rdata_end = rdata.raw_ptr + rdata.raw_size
    if pe.pclntab_off < rdata.raw_ptr or pe.pclntab_off + 72 > rdata_end:
        raise RuntimeError("Truncated Go pclntab header while locating _func.flag")
    if struct.unpack_from("<I", data, pe.pclntab_off)[0] != GOPCLN_MAGIC_120:
        raise RuntimeError("Unsupported Go pclntab magic while locating _func.flag")
    if pe.nfunc <= 0 or pe.functab_base < pe.pclntab_off or pe.functab_base + (pe.nfunc + 1) * 8 > rdata_end:
        raise RuntimeError("Go pclntab functab extends past .rdata section end")

    func_va = pe.off_to_va(func_start)
    target_rel = func_va - pe.text_va
    if target_rel < 0:
        raise RuntimeError(f"Function {hex(func_va)} precedes pclntab textStart {hex(pe.text_va)}")

    lo, hi = 0, pe.nfunc - 1
    while lo <= hi:
        mid = (lo + hi) // 2
        entry_rel, info_rel = struct.unpack_from("<II", data, pe.functab_base + mid * 8)
        if entry_rel == target_rel:
            fi = pe.functab_base + info_rel
            if fi < pe.functab_base or fi + FUNC_FLAG_OFFSET >= rdata_end or struct.unpack_from("<I", data, fi)[0] != entry_rel:
                raise RuntimeError(f"Malformed pclntab _func record for {hex(func_va)}")
            flag_off = fi + FUNC_FLAG_OFFSET
            if data[flag_off] not in (0x00, FUNC_FLAG_CAVE):
                raise RuntimeError(f"Unexpected _func.flag {data[flag_off]:#x} for {hex(func_va)}")
            return flag_off
        if entry_rel < target_rel:
            lo = mid + 1
        else:
            hi = mid - 1
    raise RuntimeError(f"Function {hex(func_va)} not found in pclntab functab")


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


def ctx_state_vas(
    data: bytes | bytearray, pe: PEInfo, funcs: dict[str, tuple[int, int]]
) -> tuple[int, int]:
    """Return `(env_seed_va, ctx_choice_va)` inside the dead 14-row logo slice header's cap high bytes.

    Bytes `+21` (`env_seed`, 0..4) and `+22` (`ctx_choice`, 0..4) sit beside `bar-color` (`+23`)
    in `.data`, are zero-initialized at startup (`cap == 14`), and are non-pointer bytes ignored by Go's GC.
    """
    hdr_va = halloween_logo_slices(data, pe, funcs)[0][2]
    return hdr_va + 21, hdr_va + 22
