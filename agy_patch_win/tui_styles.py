"""Windows x86-64 TUI style resolvers: `palette-typography`, `command-elbow`, `color-scheme`, and `code-theme`."""

from __future__ import annotations

import struct

from . import disasm
from .caves import CODE_THEME_LEAF_ROOM, COLOR_SCHEME_LEAF_ROOM, RUP_LEAF_ROOM, STB_LEAF_ROOM, halloween_logo_slices
from .pe import PEInfo, go_struct_field_offsets
from .pending import _gemini_fill
from .x64 import (
    NOP,
    PatchSite,
    assemble_x64,
    decode_jcc_target,
    decode_rel32,
    encode_call_rel32,
    encode_jmp_rel8,
    encode_jmp_rel32,
    encode_rip_lea,
    find_all,
    find_calls_to,
    find_rip_leas,
    find_unique_anchor,
    go_frame_size,
    nops,
    recoverable,
)

from agy_patch.tui_styles import (
    CODE_COMMENT_GRAY,
    COLOR_SCHEME_MODE,
    COMMAND_ELBOW,
    FOCUS_MODE,
)

CHEV_TEXT = b"\x1b[2m> \x1b[22m"
CHEV_BYTES = CHEV_TEXT + b"\x00"  # 12B C-string/Go-backing bytes

# Register indices (0..15) supported in Go x86-64 lipgloss.Style copy loops (excluding rsp=4, rbp=5, r12=12, r13=13)
_REG_MODRM = {
    "rax": 0,
    "rcx": 1,
    "rdx": 2,
    "rbx": 3,
    "rsi": 6,
    "rdi": 7,
    "r8": 8,
    "r9": 9,
    "r10": 10,
    "r11": 11,
    "r14": 14,
    "r15": 15,
}
_MODRM_TO_REG = {v: k for k, v in _REG_MODRM.items()}
_CNT_MOV_OP = {
    0xB8: "eax",
    0xB9: "ecx",
    0xBA: "edx",
    0xBB: "ebx",
    0xBE: "esi",
    0xBF: "edi",
}
_CNT_REG_NUM = {"eax": 0, "ecx": 1, "edx": 2, "ebx": 3, "esi": 6, "edi": 7, "r8d": 8, "r9d": 9, "r10d": 10, "r11d": 11}


def _find_elbow_leas(data: bytes | bytearray, pe: PEInfo, bounds: tuple[int, int]) -> list[int]:
    """Return file offsets of RIP-relative `lea` instructions loading `COMMAND_ELBOW`."""
    hits: list[int] = []
    for off, _, _, tva in find_rip_leas(data, pe, bounds):
        toff = pe.try_va_to_off(tva)
        if toff is not None and bytes(data[toff : toff + len(COMMAND_ELBOW)]) == COMMAND_ELBOW:
            hits.append(off)
    return hits


def _is_style_copy_mov_0xa(data: bytes | bytearray, pos: int) -> bool:
    """Return True if bytes near `pos` encode `mov <reg32>, 0xa` followed by `movups` (`44/45 0f 10`)."""
    for delta in range(0, 14):
        p = pos + delta
        if p + 8 > len(data):
            break
        if data[p] in (0xB8, 0xB9, 0xBA, 0xBB, 0xBF, 0xBE) and data[p + 1 : p + 5] == b"\x0a\x00\x00\x00":
            if b"\x44\x0f\x10" in data[p + 5 : p + 12] or b"\x45\x0f\x10" in data[p + 5 : p + 12]:
                return True
        if data[p] == 0x41 and data[p + 1] in (0xB8, 0xB9, 0xBA, 0xBB, 0xBC, 0xBD, 0xBE, 0xBF) and data[p + 2 : p + 6] == b"\x0a\x00\x00\x00":
            if b"\x44\x0f\x10" in data[p + 6 : p + 13] or b"\x45\x0f\x10" in data[p + 6 : p + 13]:
                return True
    return False


def _find_style_copy_disp(
    data: bytes | bytearray, start: int, end: int, *, reverse: bool = False
) -> tuple[int, int]:
    """Find `lea reg, [rsp+disp32]` (`48/4c 8d ?? 24 <disp32>`) for a Style copy; return `(disp_off, disp_val)`."""
    rng = range(end - 8, start - 1, -1) if reverse else range(start, end - 7)
    for off in rng:
        if data[off] in (0x48, 0x4C) and data[off + 1] == 0x8D and (data[off + 2] & 0xC7) == 0x84 and data[off + 3] == 0x24:
            if _is_style_copy_mov_0xa(data, off + 8):
                disp_off = off + 4
                return disp_off, struct.unpack_from("<I", data, disp_off)[0]
    raise RuntimeError(f"Could not locate Style copy `lea [rsp+disp32]` in {hex(start)}..{hex(end)}")


def _resolve_command_elbow_sites(
    data: bytes | bytearray, pe: PEInfo, funcs: dict[str, tuple[int, int]]
) -> tuple[PatchSite, ...]:
    """Patch `  ⎿  ` command-output elbows to use the reply's faint style instead of the user bar's."""
    sites: list[PatchSite] = []

    rco = funcs["renderCommandOutput"]
    rco_elbows = _find_elbow_leas(data, pe, rco)
    if len(rco_elbows) != 1:
        raise RuntimeError(f"renderCommandOutput: expected 1 `⎿` elbow, found {len(rco_elbows)}")
    rco_elbow = rco_elbows[0]
    rco_copy_off, rco_cur_disp = _find_style_copy_disp(data, rco_elbow, min(rco[1], rco_elbow + 96))
    _, reply_disp = _find_style_copy_disp(data, max(rco[0], rco_elbow - 160), rco_elbow, reverse=True)
    reply_bytes = struct.pack("<I", reply_disp)
    sites.append(
        PatchSite(
            "command-elbow",
            "render.renderCommandOutput -> `⎿` elbow in the reply's faint style, not the user bar's",
            pe.off_to_va(rco_copy_off),
            rco_copy_off,
            None if rco_cur_disp == reply_disp else struct.pack("<I", rco_cur_disp),
            reply_bytes,
        )
    )

    _, styles_fields = go_struct_field_offsets(data, pe, "*render.Styles")
    rsl = funcs["renderStyledLines"]
    rsl_styles_disp = go_frame_size(data, rsl) + 0x10
    rsl_elbow_disp = rsl_styles_disp + styles_fields["ToolArgs"]
    rsl_elbows = _find_elbow_leas(data, pe, rsl)
    if len(rsl_elbows) != 1:
        raise RuntimeError(f"renderStyledLines: expected 1 `⎿` elbow, found {len(rsl_elbows)}")
    rsl_copy_off, rsl_cur_disp = _find_style_copy_disp(data, rsl_elbows[0], min(rsl[1], rsl_elbows[0] + 96))
    if rsl_cur_disp not in (rsl_styles_disp, rsl_elbow_disp):
        raise RuntimeError(
            f"renderStyledLines: unexpected elbow style disp {hex(rsl_cur_disp)} (expected {hex(rsl_styles_disp)})"
        )
    sites.append(
        PatchSite(
            "command-elbow",
            "render.renderStyledLines -> `⎿` elbow in the reply's faint style, not the user bar's",
            pe.off_to_va(rsl_copy_off),
            rsl_copy_off,
            struct.pack("<I", rsl_styles_disp),
            struct.pack("<I", rsl_elbow_disp),
        )
    )

    rol = funcs["renderOutputLines"]
    rol_line_disp = go_frame_size(data, rol) + 0x10
    if struct.pack("<I", rol_line_disp) not in data[rol[0] : rol[1]]:
        raise RuntimeError("renderOutputLines no longer references its first Style argument")
    rol_elbows = _find_elbow_leas(data, pe, rol)
    if len(rol_elbows) != 2:
        raise RuntimeError(f"renderOutputLines: expected 2 `⎿` elbows, found {len(rol_elbows)}")
    rol_line_bytes = struct.pack("<I", rol_line_disp)
    for occurrence, eo in enumerate(rol_elbows, 1):
        copy_off, cur_disp = _find_style_copy_disp(data, eo, min(rol[1], eo + 96))
        sites.append(
            PatchSite(
                "command-elbow",
                "render.renderOutputLines -> `⎿` elbow in the reply's faint style, not the user bar's"
                + (f" [{occurrence}]" if occurrence > 1 else ""),
                pe.off_to_va(copy_off),
                copy_off,
                None if cur_disp == rol_line_disp else struct.pack("<I", cur_disp),
                rol_line_bytes,
            )
        )

    return tuple(sites)


# ---------------------------------------------------------------------------
# Shared x86-64 Style-copy folding & Go runtime/type helpers
# ---------------------------------------------------------------------------

def _enc_mov_cnt32_imm(cnt_name: str, imm: int) -> bytes:
    idx = _CNT_REG_NUM[cnt_name]
    op = (0xB8 + (idx & 7))
    prefix = b"\x41" if idx >= 8 else b""
    return prefix + bytes([op]) + struct.pack("<I", imm)


def _enc_movups_load_xmm14(base: str, disp: int | None = None) -> bytes:
    idx = _REG_MODRM[base]
    rex = 0x45 if idx >= 8 else 0x44
    low = idx & 7
    if disp is None:
        return bytes([rex, 0x0F, 0x10, 0x30 | low])
    return bytes([rex, 0x0F, 0x10, 0x70 | low]) + struct.pack("<b", disp)


def _enc_movups_store_xmm14(base: str, disp: int | None = None) -> bytes:
    idx = _REG_MODRM[base]
    rex = 0x45 if idx >= 8 else 0x44
    low = idx & 7
    if disp is None:
        return bytes([rex, 0x0F, 0x11, 0x30 | low])
    return bytes([rex, 0x0F, 0x11, 0x70 | low]) + struct.pack("<b", disp)


def _enc_add_reg_imm8(reg: str, imm8: int) -> bytes:
    idx = _REG_MODRM[reg]
    rex = 0x49 if idx >= 8 else 0x48
    return bytes([rex, 0x83, 0xC0 | (idx & 7)]) + struct.pack("<b", imm8)


def _enc_dec_cnt32(cnt_name: str) -> bytes:
    idx = _CNT_REG_NUM[cnt_name]
    prefix = b"\x41" if idx >= 8 else b""
    return prefix + bytes([0xFF, 0xC8 | (idx & 7)])


def _enc_mov_mem64_imm32(base: str, disp8: int | None, imm32: int) -> bytes:
    idx = _REG_MODRM[base]
    rex = 0x49 if idx >= 8 else 0x48
    if disp8 is None:
        return bytes([rex, 0xC7, idx & 7]) + struct.pack("<I", imm32)
    return bytes([rex, 0xC7, 0x40 | (idx & 7)]) + struct.pack("<bI", disp8, imm32)


def _enc_mov_mem64_rax(base: str, disp8: int) -> bytes:
    idx = _REG_MODRM[base]
    rex = 0x49 if idx >= 8 else 0x48
    return bytes([rex, 0x89, 0x40 | (idx & 7)]) + struct.pack("<b", disp8)


def _parse_mov_cnt_imm(data: bytes | bytearray, off: int, want_imm: int) -> tuple[str, int] | None:
    if data[off] == 0x41 and (data[off + 1] & 0xF8) == 0xB8:
        imm = struct.unpack_from("<I", data, off + 2)[0]
        if imm == want_imm:
            low = data[off + 1] & 7
            name = {0: "r8d", 1: "r9d", 2: "r10d", 3: "r11d"}.get(low)
            if name:
                return name, 6
    elif data[off] in _CNT_MOV_OP:
        imm = struct.unpack_from("<I", data, off + 1)[0]
        if imm == want_imm:
            return _CNT_MOV_OP[data[off]], 5
    return None


def _parse_movups_base(data: bytes | bytearray, off: int, is_store: bool) -> str | None:
    rex, op1, op2, modrm = data[off : off + 4]
    if rex not in (0x44, 0x45) or op1 != 0x0F or op2 != (0x11 if is_store else 0x10):
        return None
    if (modrm & 0xF8) != 0x30:
        return None
    reg_id = (8 if rex == 0x45 else 0) | (modrm & 7)
    return _MODRM_TO_REG.get(reg_id)


def _build_attr_fold(
    pe: PEInfo,
    loop_off: int,
    loop_len: int,
    src: str,
    dst: str,
    cnt: str,
    attr_mask: int,
    *,
    props_off: int = 0,
    attrs_off: int = 0x38,
) -> bytes:
    """Fold a Style copy loop to set `s.props = attr_mask` and `s.attrs = attr_mask`."""
    ops = [
        _enc_mov_mem64_imm32(src, None if props_off == 0 else props_off, attr_mask),
        _enc_mov_mem64_imm32(src, None if attrs_off == 0 else attrs_off, attr_mask),
        _enc_mov_cnt32_imm(cnt, 0x28),
        ".loop",
        _enc_movups_load_xmm14(src),
        _enc_movups_store_xmm14(dst),
        _enc_add_reg_imm8(src, 0x10),
        _enc_add_reg_imm8(dst, 0x10),
        _enc_dec_cnt32(cnt),
        ("jcc8", 0x5, ".loop"),  # jne
        _enc_movups_load_xmm14(src, -8),
        _enc_movups_store_xmm14(dst, -8),
    ]
    code = assemble_x64(pe.off_to_va(loop_off), ops)
    if len(code) > loop_len:
        raise RuntimeError(f"Folded Style copy ({len(code)}B) exceeds loop span ({loop_len}B)")
    return code + nops(loop_len - len(code))


def _find_style_copy_loop(
    data: bytes | bytearray, pe: PEInfo, start: int, end: int
) -> tuple[int, int, str, str, str]:
    """Locate the first 648B `lipgloss.Style` copy loop (stock `cnt=0xa` or folded `cnt=0x28`) in `[start, end)`."""
    for off in range(start, end - 30):
        # Case 1: stock loop opening `mov cnt, 0xa`
        parsed = _parse_mov_cnt_imm(data, off, 0xA)
        if parsed is not None:
            cnt, clen = parsed
            body = off + clen
            if body + 12 >= end:
                continue
            src = _parse_movups_base(data, body, is_store=False)
            dst = _parse_movups_base(data, body + 4, is_store=True)
            if src is None or dst is None:
                continue
            trail = _enc_movups_load_xmm14(src, -8) + _enc_movups_store_xmm14(dst, -8)
            t_off = data.find(trail, body + 36, min(end, body + 96))
            if t_off != -1:
                return off, t_off + len(trail) - off, src, dst, cnt

        # Case 2: folded loop starting with `mov qword [src], imm32` (48/49 c7) followed by `mov cnt, 0x28`
        if data[off] in (0x48, 0x49) and data[off + 1] == 0xC7 and (data[off + 2] & 0xF8) == 0x00:
            src_id = (8 if data[off] == 0x49 else 0) | (data[off + 2] & 7)
            src = _MODRM_TO_REG.get(src_id)
            if src is None:
                continue
            for scan in range(off + 7, min(end - 24, off + 28)):
                p2 = _parse_mov_cnt_imm(data, scan, 0x28)
                if p2 is None:
                    continue
                cnt, clen = p2
                body = scan + clen
                if _parse_movups_base(data, body, is_store=False) != src:
                    continue
                dst = _parse_movups_base(data, body + 4, is_store=True)
                if dst is None:
                    continue
                trail = _enc_movups_load_xmm14(src, -8) + _enc_movups_store_xmm14(dst, -8)
                t_off = data.find(trail, body + 12, min(end, body + 40))
                if t_off != -1:
                    end_off = t_off + len(trail)
                    while end_off < end and data[end_off] == 0x90:
                        end_off += 1
                    return off, end_off - off, src, dst, cnt

    raise RuntimeError(f"Could not find 648B Style copy loop in {hex(start)}..{hex(end)}")


def _make_style_fold_site(
    data: bytes | bytearray,
    pe: PEInfo,
    start: int,
    end: int,
    domain: str,
    name: str,
    attr_mask: int,
    *,
    props_off: int = 0,
    attrs_off: int = 0x38,
) -> PatchSite:
    loop_off, loop_len, src, dst, cnt = _find_style_copy_loop(data, pe, start, end)
    patched = _build_attr_fold(
        pe, loop_off, loop_len, src, dst, cnt, attr_mask, props_off=props_off, attrs_off=attrs_off
    )
    return PatchSite(
        domain=domain,
        name=name,
        va=pe.off_to_va(loop_off),
        offset=loop_off,
        original=recoverable(data, loop_off, patched),
        patched=patched,
    )


def _resolve_palette_slot_base(data: bytes | bytearray, funcs: dict[str, tuple[int, int]]) -> int:
    """Return stack displacement of the 368B `SchemeColors` copy inside `resolveStyles`."""
    rs, re_ = funcs["resolveStyles"]
    hi = min(re_, rs + 0x500)
    # Stock 368B copy opens with `mov r8d, 5; movups xmm14, [rsi]` (41 b8 05 00 00 00 44 0f 10 36)
    pos = data.find(b"\x41\xb8\x05\x00\x00\x00\x44\x0f\x10\x36", rs, hi)
    if pos == -1:
        raise RuntimeError("resolveStyles: could not find 368B SchemeColors copy loop")
    for back in range(pos - 7, max(rs, pos - 24), -1):
        if data[back : back + 4] == b"\x48\x8d\x94\x24":  # lea rdx, [rsp+disp32]
            return struct.unpack_from("<I", data, back + 4)[0]
    raise RuntimeError("resolveStyles: could not decode SchemeColors destination `lea rdx, [rsp+disp32]`")


def _find_types_init_pal_base(
    data: bytes | bytearray, pe: PEInfo, funcs: dict[str, tuple[int, int]]
) -> tuple[int, int] | None:
    """Return `(pal_base_sp_off, zero_loop_end_off)` for legacy stack zero-loop `types.init`, or `None` on v1.5.28+."""
    ts, te = funcs["typesInit"]
    lc_va = pe.off_to_va(funcs["lipglossColor"][0])
    call_12: list[int] = []
    for c_off in find_calls_to(data, pe, (ts, te), lc_va):
        # Allow optional 1-4B alignment NOPs between `mov ebx, 2` and `call lipgloss.Color`.
        mov_pos = None
        for back in (5, 6, 7, 8, 9):
            if c_off >= ts + back and data[c_off - back : c_off - back + 5] == b"\xbb\x02\x00\x00\x00":
                mov_pos = c_off - back
                break
        if mov_pos is not None:
            for _, _, _, tva in find_rip_leas(data, pe, (max(ts, mov_pos - 10), mov_pos)):
                toff = pe.try_va_to_off(tva)
                if toff is not None and data[toff : toff + 2] == b"12":
                    call_12.append(c_off)
                    break
    if len(call_12) != 1:
        return None

    # Search forward from the "12" call for the 5-iter xmm15 zero loop initializing SchemeColors on stack
    lo = call_12[0]
    hi = min(te, lo + 0x380)
    tail_pat = b"\x75\xe5\x44\x0f\x11\x39\x44\x0f\x11\x79\x10\x44\x0f\x11\x79\x20"
    for off in range(lo, hi - 48):
        if data[off : off + 4] == b"\x48\x8d\x8c\x24" and data[off + 8 : off + 13] == b"\xba\x05\x00\x00\x00":
            t_idx = data.find(tail_pat, off + 13, off + 64)
            if t_idx != -1:
                return struct.unpack_from("<I", data, off + 4)[0], t_idx + len(tail_pat)
    return None


def _decode_rsp_store(data: bytes | bytearray, off: int, reg_code: int) -> tuple[int, int] | None:
    """Decode `mov [rsp+disp], rax (reg_code=0)` or `rbx (reg_code=3)` -> `(disp, insn_len)`."""
    modrm8 = 0x44 | (reg_code << 3)
    modrm32 = 0x84 | (reg_code << 3)
    if data[off : off + 2] == b"\x48\x89":
        if data[off + 2] == modrm8 and data[off + 3] == 0x24:
            return data[off + 4], 5
        if data[off + 2] == modrm32 and data[off + 3] == 0x24:
            return struct.unpack_from("<I", data, off + 4)[0], 8
    return None


def _strip_align_nops_fwd(data: bytes | bytearray, pos: int, limit: int) -> int:
    while pos < limit:
        if data[pos] == 0x90:
            pos += 1
        elif pos + 2 <= limit and data[pos : pos + 2] == b"\x66\x90":
            pos += 2
        elif pos + 3 <= limit and data[pos : pos + 3] == b"\x0f\x1f\x00":
            pos += 3
        elif pos + 4 <= limit and data[pos : pos + 3] == b"\x0f\x1f\x40":
            pos += 4
        elif pos + 5 <= limit and data[pos : pos + 4] == b"\x0f\x1f\x44\x00":
            pos += 5
        else:
            break
    return pos


def _resolve_types_init_direct_mapassign(
    data: bytes | bytearray,
    pe: PEInfo,
    funcs: dict[str, tuple[int, int]],
    scheme: dict[str, int],
) -> tuple[tuple[int, int], tuple[int, int]]:
    """Resolve v1.5.28+ direct-mapassign `types.init` Sites #12 (`Accent`) & #13 (`UserFg`) call spans."""
    ts, te = funcs["typesInit"]
    lc_va = pe.off_to_va(funcs["lipglossColor"][0])

    # 1. Locate the unique `runtime.mapassign` call whose key Go string header points to "terminal".
    term_assigns: list[int] = []
    for off, rex, modrm, tva in find_rip_leas(data, pe, (ts, te)):
        if rex != 0x48 or modrm != 0x0D:  # lea rcx, [rip + disp32]
            continue
        if off + 12 > te or data[off + 7] != 0xE8:
            continue
        hdr_off = pe.try_va_to_off(tva)
        if hdr_off is None or hdr_off + 16 > len(data):
            continue
        s_va, s_len = struct.unpack_from("<QQ", data, hdr_off)
        if s_len != 8:
            continue
        s_off = pe.try_va_to_off(s_va)
        if s_off is not None and bytes(data[s_off : s_off + 8]) == b"terminal":
            term_assigns.append(off + 7)
    if len(term_assigns) != 1:
        raise RuntimeError(f"types.init: expected 1 mapassign for 'terminal' scheme, found {len(term_assigns)}")
    ma_off = term_assigns[0]

    def _match_stock_color_call(start: int, expected: bytes) -> int | None:
        if start < ts or start + 17 > ma_off:
            return None
        if data[start : start + 3] != b"\x48\x8d\x05":  # lea rax, [rip + disp32]
            return None
        tva = pe.off_to_va(start + 7) + struct.unpack_from("<i", data, start + 3)[0]
        toff = pe.try_va_to_off(tva)
        if toff is None or bytes(data[toff : toff + len(expected)]) != expected:
            return None
        if data[start + 7 : start + 12] != b"\xbb" + struct.pack("<I", len(expected)):
            return None
        call_off = _strip_align_nops_fwd(data, start + 12, min(ma_off, start + 17))
        if call_off + 5 > ma_off or data[call_off] != 0xE8:
            return None
        if decode_rel32(data, call_off, pe.off_to_va(call_off), 0xE8) != lc_va:
            return None
        return call_off + 5

    def _match_color_or_nil(start: int, expected: bytes, max_end: int) -> int | None:
        stock_end = _match_stock_color_call(start, expected)
        if stock_end is not None:
            return stock_end
        # Already patched: `xor eax, eax; xor ebx, ebx` (`31 c0 31 db`) + NOPs (17..22B total)
        if start >= ts and start + 17 <= max_end and data[start : start + 4] == b"\x31\xc0\x31\xdb":
            p = start + 4
            while p < min(max_end, start + 24) and data[p] == 0x90:
                p += 1
            if 17 <= p - start <= 24:
                return p
        return None

    def _decode_spill_pair(off: int) -> tuple[int, int, int] | None:
        r0 = _decode_rsp_store(data, off, 0)  # mov [rsp+itab], rax
        if r0 is None:
            return None
        r1 = _decode_rsp_store(data, off + r0[1], 3)  # mov [rsp+data], rbx
        if r1 is None:
            return None
        return r0[0], r1[0], r0[1] + r1[1]

    def _verify_itab_spill_store(sp_off: int, field_off: int) -> bool:
        win_lo, win_hi = ma_off + 5, min(te, ma_off + 0x3C0)
        if disasm.HAS_ICED_X86:
            insns = list(disasm.decode_function(data, pe, (win_lo, win_hi)))
            for i in range(len(insns) - 1):
                _, ins0 = insns[i]
                _, ins1 = insns[i + 1]
                if (
                    ins0.mnemonic == disasm.Mnemonic.MOV
                    and ins0.op0_kind == disasm.OpKind.REGISTER
                    and ins0.op1_kind == disasm.OpKind.MEMORY
                    and ins0.memory_base == disasm.Register.RSP
                    and ins0.memory_displacement == sp_off
                    and ins1.mnemonic == disasm.Mnemonic.MOV
                    and ins1.op0_kind == disasm.OpKind.MEMORY
                    and ins1.memory_base == disasm.Register.RAX
                    and ins1.memory_displacement == field_off
                    and ins1.op1_kind == disasm.OpKind.REGISTER
                    and ins1.op1_register == ins0.op0_register
                ):
                    return True
            return False
        # Pure-stdlib fallback: match `mov rcx/r11, [rsp+disp]` + `mov [rax+field_off], rcx/r11`
        for mov_lo, mov_hi in (
            (b"\x48\x8b\x8c\x24", b"\x48\x89\x48"),  # rcx
            (b"\x4c\x8b\x9c\x24", b"\x4c\x89\x58"),  # r11
            (b"\x48\x8b\x94\x24", b"\x48\x89\x50"),  # rdx
        ):
            pat = mov_lo + struct.pack("<I", sp_off) + mov_hi + bytes([field_off])
            if data.find(pat, win_lo, win_hi) != -1:
                return True
        return False

    # 2. Anchor on untouched `Border = lipgloss.Color("8")` directly between `Accent ("12")` and `UserFg ("4")`.
    matches: list[tuple[tuple[int, int], tuple[int, int]]] = []
    scan_lo = max(ts, ma_off - 0x380)
    for b_call in find_calls_to(data, pe, (scan_lo, ma_off), lc_va):
        b_start = None
        for back in range(12, 18):
            cand = b_call - back
            if _match_stock_color_call(cand, b"8") == b_call + 5:
                b_start = cand
                break
        if b_start is None:
            continue
        b_spill = _decode_spill_pair(b_call + 5)
        if b_spill is None:
            continue
        u_start = b_call + 5 + b_spill[2]
        u_end = _match_color_or_nil(u_start, b"4", ma_off)
        if u_end is None:
            continue
        u_spill = _decode_spill_pair(u_end)
        if u_spill is None:
            continue

        # Locate `Accent ("12")` call + spill pair ending right at `b_start`.
        a_found: tuple[int, int, int] | None = None
        for spill_len in (10, 13, 16):
            a_end = b_start - spill_len
            a_spill = _decode_spill_pair(a_end)
            if a_spill is None or a_spill[2] != spill_len:
                continue
            for call_len in range(17, 25):
                a_start = a_end - call_len
                if _match_color_or_nil(a_start, b"12", a_end + 1) == a_end:
                    a_found = (a_start, a_end, a_spill[0])
                    break
            if a_found is not None:
                break
        if a_found is None:
            continue
        a_start, a_end, a_itab_sp = a_found
        u_itab_sp = u_spill[0]
        if not _verify_itab_spill_store(a_itab_sp, scheme["Accent"]):
            continue
        if not _verify_itab_spill_store(u_itab_sp, scheme["UserFg"]):
            continue
        matches.append(((a_start, a_end - a_start), (u_start, u_end - u_start)))

    if len(matches) != 1:
        raise RuntimeError(
            f"types.init: expected 1 verified terminal Color('12')/Color('8')/Color('4') triad, found {len(matches)}"
        )
    return matches[0]


def _mov_rcx_rsp_len(data: bytes | bytearray, end: int) -> int:
    """Return instruction length (5 or 8) of `mov rcx, [rsp+disp]` ending right at `end`."""
    if end >= 8 and data[end - 8 : end - 4] == b"\x48\x8b\x8c\x24":
        return 8
    if end >= 5 and data[end - 5 : end - 1] == b"\x48\x8b\x4c\x24":
        return 5
    raise RuntimeError(f"Expected `mov rcx, [rsp+disp]` ending before {hex(end)}")


def _style_set_target_va(data: bytes | bytearray, pe: PEInfo, funcs: dict[str, tuple[int, int]]) -> int:
    rs, re_ = funcs["resolveStyles"]
    targets: dict[int, int] = {}
    for o in range(rs, min(re_, rs + 0x1800)):
        if data[o : o + 6] == b"\xbb\x00\x04\x00\x00\xe8":
            tgt = pe.off_to_va(o + 10) + struct.unpack_from("<i", data, o + 5 + 1)[0]
            targets[tgt] = targets.get(tgt, 0) + 1
    if not targets:
        raise RuntimeError("resolveStyles: could not locate lipgloss.Style.set target")
    return max(targets, key=lambda k: targets[k])


def _go_type_lookup(data: bytes | bytearray, pe: PEInfo, funcs: dict[str, tuple[int, int]]) -> tuple[int, int, object]:
    """Return `(bg_msg_va, zerobase_va, find_zero_struct_type)` using `RequestBackgroundColor` and `.rdata`."""
    rbc_s, rbc_e = funcs["RequestBackgroundColor"]
    leas = find_rip_leas(data, pe, (rbc_s, min(rbc_e, rbc_s + 24)))
    if len(leas) < 2:
        raise RuntimeError("tea.RequestBackgroundColor: expected two RIP-relative `lea` instructions")
    bg_msg_va, zerobase_va = leas[0][3], leas[1][3]
    ro = pe.section(".rdata")
    ro_lo, ro_hi = ro.raw_ptr, ro.raw_ptr + ro.raw_size

    bg_name = b"*tea.backgroundColorMsg"
    bg_recs = [i - 2 for i in find_all(data, bg_name, (ro_lo + 2, ro_hi)) if data[i - 1] == len(bg_name)]
    if len(bg_recs) != 1:
        raise RuntimeError(f"Expected 1 Go name record for `*tea.backgroundColorMsg`, found {len(bg_recs)}")
    types_base_off = bg_recs[0] - struct.unpack_from("<i", data, pe.va_to_off(bg_msg_va) + 40)[0]

    def find_zero_struct_type(star_name: bytes) -> int:
        recs = [i - 2 for i in find_all(data, star_name, (ro_lo + 2, ro_hi)) if data[i - 1] == len(star_name)]
        found: list[int] = []
        for rec in recs:
            rel_b = struct.pack("<i", rec - types_base_off)
            for hit in find_all(data, rel_b, (ro_lo + 40, ro_hi)):
                cand = hit - 40
                if cand % 8 == 0 and struct.unpack_from("<Q", data, cand)[0] == 0 and (data[cand + 23] & 0x1F) == 25:
                    found.append(pe.off_to_va(cand))
        if len(found) != 1:
            raise RuntimeError(f"Expected 1 zero-size Go struct type for {star_name.decode()}, found {len(found)}")
        return found[0]

    return bg_msg_va, zerobase_va, find_zero_struct_type


def _find_ext_color_type_va(data: bytes | bytearray, pe: PEInfo, funcs: dict[str, tuple[int, int]]) -> int:
    """Return `abi.Type` VA for `*ansi.IndexedColor` from `lipgloss.Color`."""
    lc_s, lc_e = funcs["lipglossColor"]
    c256 = data.find(b"\x48\x81\xf9\x00\x01\x00\x00", lc_s, lc_e)
    if c256 == -1:
        raise RuntimeError("lipgloss.Color: could not find `cmp rcx, 0x100`")
    leas = find_rip_leas(data, pe, (c256, min(lc_e, c256 + 0x30)))
    rax_leas = [tva for _, rex, modrm, tva in leas if rex == 0x48 and modrm == 0x05]
    if not rax_leas:
        raise RuntimeError("lipgloss.Color: could not find 256-color `itab` load")
    itab_off = pe.va_to_off(rax_leas[0])
    return struct.unpack_from("<Q", data, itab_off + 8)[0]


# ---------------------------------------------------------------------------
# Group: palette-typography (Sites #12-#14, #16-#22, #24-#34)
# ---------------------------------------------------------------------------

def _resolve_palette_and_typography_sites(
    data: bytes | bytearray, pe: PEInfo, funcs: dict[str, tuple[int, int]]
) -> tuple[PatchSite, ...]:
    """Sites #12-#14, #16-#22, #24-#34: palette de-blueing, typography, full-width user bar, 1-line sticky header."""
    sites: list[PatchSite] = []

    _, scheme = go_struct_field_offsets(data, pe, "*types.SchemeColors")
    _, styles_fields = go_struct_field_offsets(data, pe, "*render.Styles")
    _, style_fields = go_struct_field_offsets(data, pe, "*lipgloss.Style")
    props_off = style_fields["props"]
    attrs_off = style_fields["attrs"]
    width_off = style_fields["width"]
    if width_off >= 0x80:
        raise RuntimeError(f"lipgloss.Style.width offset {hex(width_off)} exceeds disp8 encoding")

    bg_byte_va = halloween_logo_slices(data, pe, funcs)[0][2] + 23
    bg_byte_off = pe.va_to_off(bg_byte_va)
    if data[bg_byte_off] not in (0, 237, 254):
        raise RuntimeError(f"Unexpected non-palette value {data[bg_byte_off]} at bg_byte slot {hex(bg_byte_va)}")
    ext_color_type_va = _find_ext_color_type_va(data, pe, funcs)

    # 12 & 13. types.init -> zero terminal Accent (+0x20) and UserFg (+0x40)
    pal_zero = _find_types_init_pal_base(data, pe, funcs)
    if pal_zero is not None:
        pal_base, zero_end = pal_zero
        s_hi = min(funcs["typesInit"][1], zero_end + 0x90)
        border0 = find_unique_anchor(data, (zero_end, s_hi), b"\x48\x89\x8c\x24" + struct.pack("<I", pal_base + scheme["Border"]), "typesInit Border.ptr")
        border1 = find_unique_anchor(data, (border0 + 8, s_hi), b"\x48\x89\x8c\x24" + struct.pack("<I", pal_base + scheme["Border"] + 8), "typesInit Border.len")
        agent0 = find_unique_anchor(data, (border1 + 8, s_hi), b"\x48\x89\x8c\x24" + struct.pack("<I", pal_base + scheme["AgentFg"]), "typesInit AgentFg.ptr")

        border_load_start = border0 - _mov_rcx_rsp_len(data, border0)
        s12_off = zero_end
        s12_len = border_load_start - s12_off
        if s12_len <= 0 or s12_len > 40:
            raise RuntimeError(f"types.init Site 12 unexpected span {s12_len}B")
        s12_patched = nops(s12_len)

        agent_load_start = agent0 - _mov_rcx_rsp_len(data, agent0)
        s13_off = border1 + 8
        s13_len = agent_load_start - s13_off
        if s13_len <= 0 or s13_len > 40:
            raise RuntimeError(f"types.init Site 13 unexpected span {s13_len}B")
        s13_patched = nops(s13_len)
    else:
        (s12_off, s12_len), (s13_off, s13_len) = _resolve_types_init_direct_mapassign(data, pe, funcs, scheme)
        s12_patched = b"\x31\xc0\x31\xdb" + nops(s12_len - 4)  # xor eax, eax; xor ebx, ebx; nops
        s13_patched = b"\x31\xc0\x31\xdb" + nops(s13_len - 4)

    sites.append(
        PatchSite(
            "palette-typography",
            "types.init -> terminal palette[+0x020] (Spinner & TUI Selector) nil (Primary Fg)",
            pe.off_to_va(s12_off),
            s12_off,
            recoverable(data, s12_off, s12_patched),
            s12_patched,
        )
    )
    sites.append(
        PatchSite(
            "palette-typography",
            "types.init -> terminal palette[+0x040] (User prompt) nil (Primary Fg)",
            pe.off_to_va(s13_off),
            s13_off,
            recoverable(data, s13_off, s13_patched),
            s13_patched,
        )
    )

    # 14. resolveStyles ("terminal" / transparent-bg branch) -> Selection native Reverse (\x1b[7m)
    rs, re_ = funcs["resolveStyles"]
    style_set_va = _style_set_target_va(data, pe, funcs)
    term_hits = find_all(data, b"terminal", (rs, re_))
    if len(term_hits) == 1:
        term_lo = term_hits[0]
        term_ret = find_unique_anchor(data, (term_lo, min(re_, term_lo + 0xB00)), b"\xf3\x48\xa5\xc9\xc3", "resolveStyles terminal ret")
        term_sets = find_calls_to(data, pe, (term_lo, term_ret), style_set_va)
        if not term_sets:
            raise RuntimeError("resolveStyles terminal: no Style.set calls found")
        s14_lo, s14_hi = term_sets[-1] + 5, min(term_ret, term_sets[-1] + 112)
    elif len(term_hits) == 0:
        # v1.5.29+: transparent-bg branch checks `pal.Bg == nil || pal.Bg == NoColor{}` instead of `"terminal"`,
        # then builds `Color("4")`/`Color("15")` and stores directly into `[rbx + Styles.Selection]`.
        sel_off = styles_fields["Selection"]
        sel_leas = find_all(data, b"\x48\x8d\x93" + struct.pack("<I", sel_off), (rs, re_))
        if len(sel_leas) != 1:
            raise RuntimeError(
                f"resolveStyles: expected 1 `lea rdx, [rbx+{hex(sel_off)}]` (Styles.Selection), found {len(sel_leas)}"
            )
        sel_lea = sel_leas[0]
        term_lo = sel_lea
        sel_sets = find_calls_to(data, pe, (max(rs, sel_lea - 0x100), sel_lea), style_set_va)
        if not sel_sets:
            raise RuntimeError("resolveStyles Selection: no Style.set call found before Styles.Selection store")
        s14_lo, s14_hi = sel_sets[-1] + 5, min(sel_lea, sel_sets[-1] + 112)
    else:
        raise RuntimeError(f"resolveStyles: expected 0 or 1 `terminal` constant, found {len(term_hits)}")
    sites.append(
        _make_style_fold_site(
            data,
            pe,
            s14_lo,
            s14_hi,
            "palette-typography",
            "render.resolveStyles -> terminal mouse selection highlight native Reverse (\\x1b[7m)",
            0x08,
            props_off=props_off,
            attrs_off=attrs_off,
        )
    )

    # 16, 19, 20, 21. resolveStyles head -> UserMsg bg, ToolName bold, ToolArgs faint, PromptChevron faint
    pal_sp = _resolve_palette_slot_base(data, funcs)
    up_pat = b"\x48\x8b\x8c\x24" + struct.pack("<I", pal_sp + scheme["UserFg"])
    up_off = find_unique_anchor(data, (rs, min(rs + 0x900, re_)), up_pat, "resolveStyles UserMsg UserFg")

    # Site 21: inside UserMsg right before its second Style.set call (`Bold`, 0x1 -> `Bg`, 0x800)
    um_calls = find_calls_to(data, pe, (up_off, min(up_off + 0x140, re_)), style_set_va)
    if len(um_calls) < 2:
        raise RuntimeError("resolveStyles: expected two Style.set calls in UserMsg")
    s21_call = um_calls[1]
    s21_off = s21_call - 19
    if data[s21_off : s21_off + 5] not in (b"\xbb\x01\x00\x00\x00", b"\xbb\x00\x08\x00\x00"):
        raise RuntimeError("resolveStyles Site 21: unexpected UserMsg attr setup before call Style.set")
    s21_va = pe.off_to_va(s21_off)
    s21_patched = (
        b"\xbb\x00\x08\x00\x00"
        + encode_rip_lea(s21_va + 5, ext_color_type_va, 0x48, 0x0D)
        + encode_rip_lea(s21_va + 12, bg_byte_va, 0x48, 0x3D)
    )
    sites.append(
        PatchSite(
            "palette-typography",
            "render.resolveStyles -> Styles[+0x0000] (UserPrompt) Regular + adaptive 256-color bg",
            s21_va,
            s21_off,
            recoverable(data, s21_off, s21_patched),
            s21_patched,
        )
    )

    # Site 19: ToolName reads pal.Fg (colorless Bold) instead of pal.ToolFg
    tn_win = (um_calls[1], min(um_calls[1] + 0x120, re_))
    tn_hits = []
    fg_off, tool_fg_off, muted_fg_off, accent_off = scheme["Fg"], scheme["ToolFg"], scheme["MutedFg"], scheme["Accent"]
    for base_field in (tool_fg_off, fg_off):
        ptr_pat = b"\x48\x8b\x8c\x24" + struct.pack("<I", pal_sp + base_field) + b"\x48\x85\xc9\x74\x04\x48\x8b\x49\x08\x48\x8b\xbc\x24" + struct.pack("<I", pal_sp + base_field + 8)
        tn_hits.extend(find_all(data, ptr_pat, tn_win))
    if len(tn_hits) != 1:
        raise RuntimeError(f"resolveStyles Site 19: expected 1 ToolName color load, found {len(tn_hits)}")
    s19_off = tn_hits[0]
    s19_stock = b"\x48\x8b\x8c\x24" + struct.pack("<I", pal_sp + tool_fg_off) + b"\x48\x85\xc9\x74\x04\x48\x8b\x49\x08\x48\x8b\xbc\x24" + struct.pack("<I", pal_sp + tool_fg_off + 8)
    s19_patched = b"\x48\x8b\x8c\x24" + struct.pack("<I", pal_sp + fg_off) + b"\x48\x85\xc9\x74\x04\x48\x8b\x49\x08\x48\x8b\xbc\x24" + struct.pack("<I", pal_sp + fg_off + 8)
    sites.append(
        PatchSite(
            "palette-typography",
            "render.resolveStyles -> Styles[+0x0288] (ToolName `Bash`/`Edit`/`Read`) colorless Bold",
            pe.off_to_va(s19_off),
            s19_off,
            s19_stock,
            s19_patched,
        )
    )

    # Site 20: ToolArgs reads pal.MutedFg -> fold copy loop after its Style.set(0x400) to native Faint (0x20)
    ta_pat = b"\x48\x8b\x8c\x24" + struct.pack("<I", pal_sp + muted_fg_off)
    ta_off = find_unique_anchor(data, (s19_off + 0x60, min(s19_off + 0x200, re_)), ta_pat, "resolveStyles ToolArgs MutedFg")
    ta_calls = find_calls_to(data, pe, (ta_off, min(ta_off + 0x80, re_)), style_set_va)
    if not ta_calls:
        raise RuntimeError("resolveStyles Site 20: ToolArgs Style.set call not found")
    sites.append(
        _make_style_fold_site(
            data,
            pe,
            ta_calls[0] + 5,
            min(re_, ta_calls[0] + 96),
            "palette-typography",
            "render.resolveStyles -> Styles[+0x0510] (ToolArgs `(xxx)` & CoT header) native Faint (\\x1b[2m)",
            0x20,
            props_off=props_off,
            attrs_off=attrs_off,
        )
    )

    # Site 16: PromptChevron copy loop right before the unique back-to-back xmm15 zero loop in resolveStyles
    acc_pat = b"\x48\x8b\x8c\x24" + struct.pack("<I", pal_sp + accent_off)
    zero_tail = b"\x44\x0f\x11\x7a\xf8"
    zero_head_b = b"\x44\x0f\x11\x3a"
    z_hits: list[int] = []
    for off in find_all(data, b"\x44\x0f\x11\x38", (up_off, term_lo)):
        # Previous field zeroed with `movups [rdx], xmm15` (`44 0f 11 3a`) ending right before `lea rax, [rsp+disp32]`
        prev_slice = data[max(up_off, off - 64) : off]
        if zero_head_b in prev_slice and zero_tail in prev_slice:
            # Verify prev_slice immediately follows a Style copy trail `movups [rdx-8], xmm14` and builds from pal.Accent
            if (
                b"\x44\x0f\x11\x72\xf8" in data[max(up_off, off - 96) : off - 40]
                and acc_pat in data[max(up_off, off - 260) : off]
            ):
                z_hits.append(off - 64)
    if len(z_hits) != 1:
        raise RuntimeError(f"resolveStyles Site 16: expected 1 PromptChevron back-to-back zero loop, found {len(z_hits)}")
    # Search backwards from z_hits[0] for the Chevron copy loop (preceded by pal.Accent load & Style.set)
    chev_lo = max(up_off, z_hits[0] - 104)
    sites.append(
        _make_style_fold_site(
            data,
            pe,
            chev_lo,
            min(term_lo, z_hits[0] + 24),
            "palette-typography",
            "render.resolveStyles -> PromptChevron (`>` in input box) native Faint (\\x1b[2m)",
            0x20,
            props_off=props_off,
            attrs_off=attrs_off,
        )
    )

    # 17 & 18. render.glamourStyle -> inline `code` (Accent -> ToolFg)
    gs_s, gs_e = funcs["glamourStyle"]
    gs_pal_sp = go_frame_size(data, (gs_s, gs_e)) + 0x10
    acc_off = gs_pal_sp + accent_off
    tool_off = gs_pal_sp + tool_fg_off
    s17_hits: list[int] = []
    for cand_off in (acc_off, tool_off):
        pat17 = b"\x48\x8b\x8c\x24" + struct.pack("<I", cand_off)
        for off in find_all(data, pat17, (gs_s, gs_e)):
            win = data[off : min(gs_e, off + 0x60)]
            if b"\x48\x85\xc9" in win[:16] and (b"\x48\x8b\x84\x24" + struct.pack("<I", cand_off)) in win:
                s17_hits.append(off)
    if len(s17_hits) != 1:
        raise RuntimeError(f"glamourStyle Site 17: expected 1 Code.Color check, found {len(s17_hits)}")
    s17_off = s17_hits[0]
    s17_orig = b"\x48\x8b\x8c\x24" + struct.pack("<I", acc_off)
    s17_patched = b"\x48\x8b\x8c\x24" + struct.pack("<I", tool_off)
    sites.append(
        PatchSite(
            "palette-typography",
            "render.glamourStyle -> inline `code` check uses palette[+0x0d0] (ANSI 3)",
            pe.off_to_va(s17_off),
            s17_off,
            s17_orig,
            s17_patched,
        )
    )

    s18_pats_orig = b"\x48\x8b\x84\x24" + struct.pack("<I", acc_off) + b"\x48\x8b\x9c\x24" + struct.pack("<I", acc_off + 8)
    s18_pats_pat = b"\x48\x8b\x84\x24" + struct.pack("<I", tool_off) + b"\x48\x8b\x9c\x24" + struct.pack("<I", tool_off + 8)
    s18_hits = [
        o
        for pat in (s18_pats_orig, s18_pats_pat)
        for o in find_all(data, pat, (s17_off + 8, min(gs_e, s17_off + 0x80)))
    ]
    if len(s18_hits) != 1:
        raise RuntimeError(f"glamourStyle Site 18: expected 1 Code.Color pair load, found {len(s18_hits)}")
    s18_off = s18_hits[0]
    sites.append(
        PatchSite(
            "palette-typography",
            "render.glamourStyle -> inline `code` color uses palette[+0x0d0] (ANSI 3)",
            pe.off_to_va(s18_off),
            s18_off,
            s18_pats_orig,
            s18_pats_pat,
        )
    )

    # 24, 22, 25. render.renderUserPrompt
    rup_s, rup_e = funcs["renderUserPrompt"]
    rup_styles_off = go_frame_size(data, (rup_s, rup_e)) + 0x10
    rup_user_off = rup_styles_off + styles_fields["UserMsg"]
    layout = _gemini_fill(pe, funcs)[3]

    legacy_s24_needle = b"\x48\x8d\x51\xfe\x48\x89\x94\x24"
    if data.find(legacy_s24_needle, rup_s, min(rup_e, rup_s + 0x60)) != -1:
        # <= v1.5.31 inline rule construction inside renderUserPrompt
        s24_anchor = find_unique_anchor(
            data, (rup_s, rup_s + 0x60), legacy_s24_needle, "renderUserPrompt lea [rcx-2]"
        )
        s24_off = s24_anchor + 12
        s24_end = find_unique_anchor(data, (s24_off + 0x40, rup_e), b"\x48\x83\xfa\x02\x7e\x39", "renderUserPrompt after rule") - 8
        if data[s24_end : s24_end + 4] != b"\x48\x8b\x94\x24":
            raise RuntimeError("renderUserPrompt Site 24: unexpected instruction before `cmp rdx, 2`")
        s24_span = s24_end - s24_off
        if s24_span < 0x90 or s24_span > 0xD0:
            raise RuntimeError(f"renderUserPrompt Site 24: unexpected span {s24_span}B")
        s24_va = pe.off_to_va(s24_off)
        s24_end_va = pe.off_to_va(s24_end)
        chev_off = s24_end - 16
        chev_va = s24_end_va - 16

        if data[chev_off : chev_off + len(CHEV_BYTES)] == CHEV_BYTES:
            # Already patched: extract the 4 cleared stack spill slots from `mov qword [rsp+disp32], rax`
            zero_start = data.find(b"\x31\xc0\x48\x89\x84\x24", s24_off, chev_off)
            if zero_start == -1:
                raise RuntimeError("renderUserPrompt Site 24: cannot recover zeroed rule slots from patched binary")
            rule_slots = [struct.unpack_from("<I", data, zero_start + 2 + i * 8 + 4)[0] for i in range(4)]
            s24_orig: bytes | None = None
        else:
            # Stock: extract the 4 rule spill slots around `call strings.Repeat` and `call Style.Render`
            rep_calls = find_calls_to(data, pe, (s24_off, s24_end), pe.off_to_va(funcs["stringsRepeat"][0]))
            if len(rep_calls) != 1:
                raise RuntimeError("renderUserPrompt Site 24: expected 1 strings.Repeat call in rule block")
            rc = rep_calls[0]
            if data[rc + 5 : rc + 9] != b"\x48\x89\x9c\x24" or data[rc + 13 : rc + 17] != b"\x48\x89\x84\x24":
                raise RuntimeError("renderUserPrompt Site 24: unexpected strings.Repeat spill encoding")
            slot_rlen = struct.unpack_from("<I", data, rc + 9)[0]
            slot_rptr = struct.unpack_from("<I", data, rc + 17)[0]
            ren_calls = find_calls_to(data, pe, (rc + 20, s24_end), pe.off_to_va(funcs["styleRender"][0]))
            if len(ren_calls) != 1:
                raise RuntimeError("renderUserPrompt Site 24: expected 1 Style.Render call in rule block")
            rnc = ren_calls[0]
            if data[rnc + 5 : rnc + 9] != b"\x48\x89\x84\x24" or data[rnc + 13 : rnc + 17] != b"\x48\x89\x9c\x24":
                raise RuntimeError("renderUserPrompt Site 24: unexpected Style.Render spill encoding")
            slot_sptr = struct.unpack_from("<I", data, rnc + 9)[0]
            slot_slen = struct.unpack_from("<I", data, rnc + 17)[0]
            rule_slots = [slot_rlen, slot_rptr, slot_sptr, slot_slen]
            s24_orig = bytes(data[s24_off:s24_end])

        s24_head = (
            b"\x80\x3d" + struct.pack("<i", bg_byte_va - (s24_va + 7)) + b"\x00"
            + b"\x75\x07"
            + b"\xc6\x05" + struct.pack("<i", bg_byte_va - (s24_va + 16)) + b"\xed"
        )
        assert len(s24_head) == 16
        s24_body_ops = [
            b"\x48\xc7\x84\x24" + struct.pack("<II", rup_user_off + props_off, 0x2800),
            b"\x48\x89\x8c\x24" + struct.pack("<I", rup_user_off + width_off),
            b"\x31\xc0",  # xor eax, eax
        ]
        for sl in rule_slots:
            s24_body_ops.append(b"\x48\x89\x84\x24" + struct.pack("<I", sl))
        s24_body_ops.append(("jmp32", s24_end_va))
        s24_code = s24_head + assemble_x64(s24_va + len(s24_head), s24_body_ops)
        if len(s24_code) > chev_off - s24_off:
            raise RuntimeError(f"renderUserPrompt Site 24 code ({len(s24_code)}B) exceeds {chev_off - s24_off}B")
        s24_patched = s24_code + nops((chev_off - s24_off) - len(s24_code)) + CHEV_BYTES + nops(16 - len(CHEV_BYTES))
        assert len(s24_patched) == s24_span
        sites.append(
            PatchSite(
                "palette-typography",
                "render.renderUserPrompt -> full-width background bar (s.props=0x2800, s.width=termWidth) & omit rule",
                s24_va,
                s24_off,
                s24_orig,
                s24_patched,
            )
        )
    else:
        # v1.5.32+: upstream extracted `render.userPromptSeparator(termWidth, styles)` into a 43B call block
        # right before `cmp termWidth, 2; jle fast_exit`. Detour to a call-free leaf in `halloween.paint`
        # while keeping `CHEV_BYTES` at `s24_end - 16`.
        if "userPromptSeparator" not in funcs:
            raise RuntimeError("renderUserPrompt Site 24: missing render.userPromptSeparator symbol")
        cmp_hits: list[tuple[int, int, int]] = []
        for o in range(rup_s + 0x40, min(rup_e - 14, rup_s + 0x100)):
            if data[o : o + 4] == b"\x48\x8b\x94\x24" and data[o + 8 : o + 12] == b"\x48\x83\xfa\x02":
                dec = decode_jcc_target(data, o + 12, pe.off_to_va(o + 12))
                if dec is not None and dec[0] == 0xE:  # jle fast_exit
                    tw_slot = struct.unpack_from("<I", data, o + 4)[0]
                    cmp_hits.append((o, tw_slot, pe.va_to_off(dec[2])))
        if len(cmp_hits) != 1:
            raise RuntimeError(f"renderUserPrompt Site 24: expected 1 `termWidth <= 2` check, found {len(cmp_hits)}")
        s24_end, tw_slot, fast_exit_off = cmp_hits[0]

        tw_save_pat = b"\x48\x89\x8c\x24" + struct.pack("<I", tw_slot)
        tw_save_off = find_unique_anchor(data, (rup_s, s24_end), tw_save_pat, "renderUserPrompt termWidth save")
        if data[tw_save_off + 8 : tw_save_off + 12] != b"\x48\x89\x9c\x24" or data[tw_save_off + 16 : tw_save_off + 20] != b"\x48\x89\x84\x24":
            raise RuntimeError("renderUserPrompt Site 24: unexpected arg spill sequence before userPromptSeparator")
        s24_off = tw_save_off + 24
        s24_span = s24_end - s24_off
        if s24_span < 24 or s24_span > 0x60:
            raise RuntimeError(f"renderUserPrompt Site 24: unexpected userPromptSeparator block span {s24_span}B")
        s24_va = pe.off_to_va(s24_off)
        s24_end_va = pe.off_to_va(s24_end)
        chev_off = s24_end - 16
        chev_va = s24_end_va - 16

        # Recover rule.ptr / rule.len spill slots from the untouched `termWidth <= 2` fast exit
        # so both stock and already-patched binaries resolve identically.
        cs3_va = pe.off_to_va(funcs["concatstring3"][0])
        fast_cat3s = [
            c
            for c in find_calls_to(data, pe, (fast_exit_off, min(rup_e, fast_exit_off + 0x100)), cs3_va)
            if bytes(data[c + 5 : c + 7]) == b"\xc9\xc3"
        ]
        if len(fast_cat3s) != 1:
            raise RuntimeError(
                f"renderUserPrompt Site 24: expected 1 concatstring3 in termWidth <= 2 path, found {len(fast_cat3s)}"
            )
        fc = fast_cat3s[0]
        if data[fc - 8 : fc - 4] != b"\x48\x8b\x9c\x24":
            raise RuntimeError("renderUserPrompt Site 24: rule.ptr load moved in termWidth <= 2 path")
        slot_rptr = struct.unpack_from("<I", data, fc - 4)[0]
        rlen_movs = find_all(data, b"\x48\x8b\x8c\x24", (max(fast_exit_off, fc - 0x30), fc - 8))
        if len(rlen_movs) != 1:
            raise RuntimeError(
                f"renderUserPrompt Site 24: expected 1 rule.len load in termWidth <= 2 path, found {len(rlen_movs)}"
            )
        slot_rlen = struct.unpack_from("<I", data, rlen_movs[0] + 4)[0]

        rup_leaf_off = layout["rup_leaf"]
        rup_leaf_va = pe.off_to_va(rup_leaf_off)
        rup_leaf_head = (
            b"\x80\x3d" + struct.pack("<i", bg_byte_va - (rup_leaf_va + 7)) + b"\x00"
            + b"\x75\x07"
            + b"\xc6\x05" + struct.pack("<i", bg_byte_va - (rup_leaf_va + 16)) + b"\xed"
        )
        assert len(rup_leaf_head) == 16
        rup_leaf_ops = [
            b"\x48\xc7\x84\x24" + struct.pack("<II", rup_user_off + props_off, 0x2800),
            b"\x48\x89\x8c\x24" + struct.pack("<I", rup_user_off + width_off),
            b"\x31\xc0",  # xor eax, eax
            b"\x48\x89\x84\x24" + struct.pack("<I", slot_rptr),
            b"\x48\x89\x84\x24" + struct.pack("<I", slot_rlen),
            ("jmp32", s24_end_va),
        ]
        rup_leaf_code = rup_leaf_head + assemble_x64(rup_leaf_va + len(rup_leaf_head), rup_leaf_ops)
        if len(rup_leaf_code) > RUP_LEAF_ROOM:
            raise RuntimeError(f"renderUserPrompt leaf ({len(rup_leaf_code)}B) exceeds {RUP_LEAF_ROOM}B")

        s24_jmp = encode_jmp_rel32(s24_va, rup_leaf_va)
        s24_patched = s24_jmp + nops((chev_off - s24_off) - len(s24_jmp)) + CHEV_BYTES + nops(16 - len(CHEV_BYTES))
        assert len(s24_patched) == s24_span

        s24_cur = bytes(data[s24_off:s24_end])
        if s24_cur == s24_patched:
            s24_orig = None
        else:
            ups_va = pe.off_to_va(funcs["userPromptSeparator"][0])
            expected_call = encode_call_rel32(s24_va + 22, ups_va)
            expected_stock_head = (
                b"\x48\x89\xe7"
                + b"\x48\x8d\xb4\x24" + struct.pack("<I", rup_styles_off)
                + b"\x48\x89\xc8"
            )
            expected_stock_tail = (
                b"\x48\x89\x84\x24" + struct.pack("<I", slot_rptr)
                + b"\x48\x89\x9c\x24" + struct.pack("<I", slot_rlen)
            )
            if not (
                s24_span == 43
                and s24_cur[:14] == expected_stock_head
                and s24_cur[14] == 0xB9
                and s24_cur[19:22] == b"\xf3\x48\xa5"
                and s24_cur[22:27] == expected_call
                and s24_cur[27:43] == expected_stock_tail
            ):
                raise RuntimeError("renderUserPrompt Site 24: unexpected userPromptSeparator call block")
            if disasm.HAS_ICED_X86:
                for ins_off, insn in disasm.decode_function(data, pe, (rup_s, rup_e)):
                    target = insn.near_branch_target
                    if target and s24_va < target < s24_end_va:
                        raise RuntimeError(
                            f"renderUserPrompt Site 24: unexpected branch into rule block from {hex(ins_off)}"
                        )
            s24_orig = s24_cur

        sites.append(
            PatchSite(
                "palette-typography",
                "render.renderUserPrompt -> full-width background bar (s.props=0x2800, s.width=termWidth) & omit rule",
                s24_va,
                s24_off,
                s24_orig,
                s24_patched,
            )
        )
        sites.append(
            PatchSite(
                "palette-typography",
                "halloween.paint -> renderUserPrompt full-width bar & rule-zeroing leaf",
                rup_leaf_va,
                rup_leaf_off,
                recoverable(data, rup_leaf_off, rup_leaf_code),
                rup_leaf_code,
            )
        )

    # Site 22: renderUserPrompt first line `> ` -> Faint `\x1b[2m> \x1b[22m`
    cs2_va = pe.off_to_va(funcs["concatstring2"][0])
    s22_hits: list[int] = []
    for c_off in find_calls_to(data, pe, (rup_s, rup_e), cs2_va):
        if c_off < rup_s + 24 or data[c_off - 6 : c_off] != b"\x4c\x89\xd7\x4c\x89\xce":
            continue
        p = c_off - 18
        if data[p] in (0x48, 0x4C) and data[p + 1] == 0x8D and data[p + 2] == 0x1D and data[p + 7] == 0xB9:
            sln = struct.unpack_from("<I", data, p + 8)[0]
            str_va = pe.off_to_va(p + 7) + struct.unpack_from("<i", data, p + 3)[0]
            if sln == len(CHEV_TEXT) and str_va == chev_va:
                s22_hits.append(p)
            elif sln == 2:
                str_off = pe.try_va_to_off(str_va)
                if str_off is not None and bytes(data[str_off : str_off + 2]) == b"> ":
                    s22_hits.append(p)
    if len(s22_hits) != 1:
        raise RuntimeError(f"renderUserPrompt Site 22: expected 1 first-line chevron load, found {len(s22_hits)}")
    s22_off = s22_hits[0]
    s22_va = pe.off_to_va(s22_off)
    s22_patched = encode_rip_lea(s22_va, chev_va, 0x48, 0x1D) + b"\xb9" + struct.pack("<I", len(CHEV_TEXT))
    sites.append(
        PatchSite(
            "palette-typography",
            "render.renderUserPrompt -> dimmed Faint `> ` chevron (\\x1b[2m> \\x1b[22m)",
            s22_va,
            s22_off,
            recoverable(data, s22_off, s22_patched),
            s22_patched,
        )
    )

    # Site 25: renderUserPrompt tail after strings.Join -> jump directly to `leave; ret`
    sj_calls = find_calls_to(data, pe, (rup_s, rup_e), pe.off_to_va(funcs["stringsJoin"][0]))
    if len(sj_calls) != 1:
        raise RuntimeError(f"renderUserPrompt Site 25: expected 1 strings.Join call, found {len(sj_calls)}")
    s25_off = sj_calls[0] + 5
    epi_off = data.find(b"\xc9\xc3", s25_off, min(rup_e, s25_off + 0x50))
    if epi_off == -1:
        raise RuntimeError("renderUserPrompt Site 25: epilogue `leave; ret` not found")
    s25_va = pe.off_to_va(s25_off)
    s25_patched = encode_jmp_rel8(s25_va, pe.off_to_va(epi_off)) + nops(6)
    sites.append(
        PatchSite(
            "palette-typography",
            "render.renderUserPrompt -> omit `───` horizontal rule above user prompt",
            s25_va,
            s25_off,
            None if bytes(data[s25_off : s25_off + 8]) == s25_patched else bytes(data[s25_off : s25_off + 8]),
            s25_patched,
        )
    )

    # 26-30. render.StickyPrompt
    sp_s, sp_e = funcs["StickyPrompt"]
    sp_w_off = find_unique_anchor(data, (sp_s, sp_s + 0x50), b"\x48\x89\x8c\x24", "StickyPrompt width slot")
    sp_width_slot = struct.unpack_from("<I", data, sp_w_off + 4)[0]

    # Site 26: chevron `> ` -> `\x1b[2m> \x1b[22m`
    s26_hits: list[int] = []
    for c_off in find_calls_to(data, pe, (sp_s, sp_e), cs2_va):
        win_lo = max(sp_s, c_off - 32)
        for p in range(win_lo, c_off - 19):
            if data[p] == 0xB9 and struct.unpack_from("<I", data, p + 1)[0] in (2, 11) and data[p + 5 : p + 13] == b"\x48\x89\xc7\x48\x89\xde\x31\xc0" and data[p + 13 : p + 16] == b"\x48\x8d\x1d":
                s26_hits.append(p)
    if len(s26_hits) != 1:
        raise RuntimeError(f"StickyPrompt Site 26: expected 1 chevron concatstring2 sequence, found {len(s26_hits)}")
    s26_off = s26_hits[0]
    s26_va = pe.off_to_va(s26_off)
    s26_patched = (
        b"\xb9" + struct.pack("<I", len(CHEV_TEXT))
        + b"\x48\x89\xc7\x48\x89\xde\x31\xc0"
        + encode_rip_lea(s26_va + 13, chev_va, 0x48, 0x1D)
    )
    sites.append(
        PatchSite(
            "palette-typography",
            "render.StickyPrompt -> dimmed Faint `> ` chevron (\\x1b[2m> \\x1b[22m)",
            s26_va,
            s26_off,
            recoverable(data, s26_off, s26_patched),
            s26_patched,
        )
    )

    # Site 27: skip `strings.Repeat("─", ...)` construction
    sr_va = pe.off_to_va(funcs["styleRender"][0])
    sp_ren = find_calls_to(data, pe, (sp_s, sp_e), sr_va)
    if len(sp_ren) not in (1, 2):
        raise RuntimeError(f"StickyPrompt: expected 1 or 2 Style.Render calls, found {len(sp_ren)}")
    r1 = sp_ren[0]
    r2: int | None = sp_ren[1] if len(sp_ren) == 2 else None
    sp_rep = find_calls_to(data, pe, (sp_s, r1), pe.off_to_va(funcs["stringsRepeat"][0]))
    if len(sp_rep) == 1:
        rp_c = sp_rep[0]
        s27_off = rp_c - 20  # 7B lea rax + 5B mov ebx,3 + 8B mov rcx,[rsp+disp32]
        s27_end = rp_c + 21  # 5B call + 8B mov [rsp+slot],rax + 8B mov [rsp+slot],rbx
        if data[s27_off : s27_off + 3] != b"\x48\x8d\x05" or data[rp_c + 5 : rp_c + 9] != b"\x48\x89\x84\x24":
            raise RuntimeError("StickyPrompt Site 27: unexpected stock rule construction bytes")
        slot27_a = struct.unpack_from("<I", data, rp_c + 9)[0]
        slot27_b = struct.unpack_from("<I", data, rp_c + 17)[0]
        s27_orig: bytes | None = bytes(data[s27_off:s27_end])
    elif len(sp_rep) == 0:
        s27_hits = [
            o
            for o in range(sp_s, r1 - 20)
            if data[o : o + 6] == b"\x31\xc0\x48\x89\x84\x24"
            and data[o + 10 : o + 14] == b"\x48\x89\x84\x24"
            and data[o + 18] == 0xEB
        ]
        if len(s27_hits) != 1:
            raise RuntimeError(f"StickyPrompt Site 27: expected 1 patched prologue before Style.Render, found {len(s27_hits)}")
        s27_off = s27_hits[0]
        s27_end = s27_off + 20 + struct.unpack_from("<b", data, s27_off + 19)[0]
        slot27_a = struct.unpack_from("<I", data, s27_off + 6)[0]
        slot27_b = struct.unpack_from("<I", data, s27_off + 14)[0]
        s27_orig = None
    else:
        raise RuntimeError(f"StickyPrompt Site 27: expected 0 or 1 strings.Repeat calls before Style.Render, found {len(sp_rep)}")
    s27_span = s27_end - s27_off
    s27_va = pe.off_to_va(s27_off)
    s27_code = (
        b"\x31\xc0"
        + b"\x48\x89\x84\x24" + struct.pack("<I", slot27_a)
        + b"\x48\x89\x84\x24" + struct.pack("<I", slot27_b)
        + encode_jmp_rel8(s27_va + 18, pe.off_to_va(s27_end))
    )
    if len(s27_code) > s27_span:
        raise RuntimeError("StickyPrompt Site 27 overflow")
    s27_patched = s27_code + nops(s27_span - len(s27_code))
    sites.append(
        PatchSite(
            "palette-typography",
            "render.StickyPrompt -> skip `───` horizontal rule construction",
            s27_va,
            s27_off,
            s27_orig,
            s27_patched,
        )
    )

    # Site 28: second 648B Style copy before first Style.Render (the one copying into [rsp]) -> props=0x2800, width=termWidth
    loop1_off, loop1_len, _, _, _ = _find_style_copy_loop(data, pe, s27_end, r1)
    loop2_off, loop2_len, l2_src, l2_dst, l2_cnt = _find_style_copy_loop(data, pe, loop1_off + loop1_len, r1)
    s28_va = pe.off_to_va(loop2_off)
    s28_ops = [
        _enc_mov_mem64_imm32(l2_src, None if props_off == 0 else props_off, 0x2800),
        b"\x48\x8b\x84\x24" + struct.pack("<I", sp_width_slot),
        _enc_mov_mem64_rax(l2_src, width_off),
        _enc_mov_cnt32_imm(l2_cnt, 0x28),
        ".loop",
        _enc_movups_load_xmm14(l2_src),
        _enc_movups_store_xmm14(l2_dst),
        _enc_add_reg_imm8(l2_src, 0x10),
        _enc_add_reg_imm8(l2_dst, 0x10),
        _enc_dec_cnt32(l2_cnt),
        ("jcc8", 0x5, ".loop"),
        _enc_movups_load_xmm14(l2_src, -8),
        _enc_movups_store_xmm14(l2_dst, -8),
    ]
    s28_code = assemble_x64(s28_va, s28_ops)
    if len(s28_code) > loop2_len:
        raise RuntimeError(f"StickyPrompt Site 28 code ({len(s28_code)}B) exceeds loop ({loop2_len}B)")
    s28_patched = s28_code + nops(loop2_len - len(s28_code))
    sites.append(
        PatchSite(
            "palette-typography",
            "render.StickyPrompt -> full-width background bar (s.props=0x2800, s.width=termWidth)",
            s28_va,
            loop2_off,
            recoverable(data, loop2_off, s28_patched),
            s28_patched,
        )
    )

    # Site 29: skip rule Style.Render (`r1 + 21` .. `r2 + 21`, right before `mov eax, 0x20`)
    s29_off = r1 + 21
    s29_end = (
        r2 + 21
        if r2 is not None
        else find_unique_anchor(data, (r1 + 21, sp_e), b"\xb8\x20\x00\x00\x00", "StickyPrompt Site 29 end")
    )
    s29_span = s29_end - s29_off
    if s29_span < 0x80 or data[s29_end : s29_end + 5] != b"\xb8\x20\x00\x00\x00":
        raise RuntimeError("StickyPrompt Site 29: unexpected bounds around second Style.Render")
    s29_va = pe.off_to_va(s29_off)
    if data[s29_off : s29_off + 6] == b"\x31\xc0\x48\x89\x84\x24":
        slot29_a = struct.unpack_from("<I", data, s29_off + 6)[0]
        slot29_b = struct.unpack_from("<I", data, s29_off + 14)[0]
        s29_orig: bytes | None = None
    else:
        if r2 is None or data[r2 + 5 : r2 + 9] != b"\x48\x89\x84\x24" or data[r2 + 13 : r2 + 17] != b"\x48\x89\x9c\x24":
            raise RuntimeError("StickyPrompt Site 29: unexpected rule Style.Render spill encoding")
        slot29_a = struct.unpack_from("<I", data, r2 + 9)[0]
        slot29_b = struct.unpack_from("<I", data, r2 + 17)[0]
        s29_orig = bytes(data[s29_off:s29_end])
    s29_code = (
        b"\x31\xc0"
        + b"\x48\x89\x84\x24" + struct.pack("<I", slot29_a)
        + b"\x48\x89\x84\x24" + struct.pack("<I", slot29_b)
        + encode_jmp_rel32(s29_va + 18, pe.off_to_va(s29_end))
    )
    s29_patched = s29_code + nops(s29_span - len(s29_code))
    sites.append(
        PatchSite(
            "palette-typography",
            "render.StickyPrompt -> skip `───` rule styling",
            s29_va,
            s29_off,
            s29_orig,
            s29_patched,
        )
    )

    # Site 30: StickyPrompt return slice len 2 -> 1
    s30_hits = [
        o
        for o in range(s29_end, sp_e - 8)
        if data[o : o + 9] in (b"\xbb\x02\x00\x00\x00\x89\xd9\xc9\xc3", b"\xbb\x01\x00\x00\x00\x89\xd9\xc9\xc3")
    ]
    if len(s30_hits) != 1:
        raise RuntimeError(f"StickyPrompt Site 30: expected 1 trailing slice len, found {len(s30_hits)}")
    s30_off = s30_hits[0]
    sites.append(
        PatchSite(
            "palette-typography",
            "render.StickyPrompt -> return 1-line sticky header slice (len=1)",
            pe.off_to_va(s30_off),
            s30_off,
            b"\xbb\x02\x00\x00\x00",
            b"\xbb\x01\x00\x00\x00",
        )
    )

    # 31-33. ConversationModel 1-line sticky header height
    ph_s, ph_e = funcs["pinHeader"]
    s31_hits: list[tuple[int, bytes]] = []
    if disasm.HAS_ICED_X86:
        insns = [(off, ins) for off, ins in disasm.decode_function(data, pe, (ph_s, ph_e)) if not disasm.is_nop_insn(ins)]
        for i in range(len(insns) - 3):
            o0, i0 = insns[i]
            _, i1 = insns[i + 1]
            _, i2 = insns[i + 2]
            _, i3 = insns[i + 3]
            if (
                i0.mnemonic == disasm.Mnemonic.LEA
                and len(i0) == 5
                and i0.op0_kind == disasm.OpKind.REGISTER
                and i0.op1_kind == disasm.OpKind.MEMORY
                and i0.memory_base != disasm.Register.NONE
                and i0.memory_index != disasm.Register.NONE
                and data[o0 + 4] in (0xFE, 0xFF)
                and i1.mnemonic == disasm.Mnemonic.TEST
                and i1.op0_kind == disasm.OpKind.REGISTER
                and i1.op1_kind == disasm.OpKind.REGISTER
                and i1.op0_register == i0.op0_register
                and i1.op1_register == i0.op0_register
                and i2.mnemonic == disasm.Mnemonic.MOV
                and disasm.is_imm_op(i2.op1_kind)
                and int(i2.immediate(1)) == 0
                and i3.mnemonic == disasm.Mnemonic.CMOVG
                and i3.op1_kind == disasm.OpKind.REGISTER
                and i3.op1_register == i0.op0_register
            ):
                s31_hits.append((o0, bytes(data[o0 : o0 + 4])))
    else:
        for lea_pfx, tail_pat in (
            (b"\x48\x8d\x4c\x0a", b"\x48\x85\xc9\xba\x00\x00\x00\x00\x48\x0f\x4f\xd1"),
            (b"\x48\x8d\x54\x16", b"\x48\x85\xd2\xbe\x00\x00\x00\x00\x48\x0f\x4f\xf2"),
        ):
            for o in range(ph_s, ph_e - 17):
                if data[o : o + 4] == lea_pfx and data[o + 4] in (0xFE, 0xFF) and data[o + 5 : o + 17] == tail_pat:
                    s31_hits.append((o, lea_pfx))
    if len(s31_hits) != 1:
        raise RuntimeError(f"pinHeader Site 31: expected 1 sticky height subtract, found {len(s31_hits)}")
    s31_off, s31_pfx = s31_hits[0]
    sites.append(
        PatchSite(
            "palette-typography",
            "model.(*ConversationModel).pinHeader -> 1-line sticky header height",
            pe.off_to_va(s31_off),
            s31_off,
            s31_pfx + b"\xfe",
            s31_pfx + b"\xff",
        )
    )

    spi_s, spi_e = funcs["stickyPromptItem"]
    s32_hits = [
        o
        for o in range(spi_s, spi_e - 8)
        if data[o : o + 3] == b"\x48\x8d\x7b"
        and data[o + 3] in (0x02, 0x01)
        and data[o + 4 : o + 7] == b"\x48\x89\x7c"
    ]
    if len(s32_hits) != 1:
        raise RuntimeError(f"stickyPromptItem Site 32: expected 1 threshold add, found {len(s32_hits)}")
    s32_off = s32_hits[0]
    sites.append(
        PatchSite(
            "palette-typography",
            "model.(*ConversationModel).stickyPromptItem -> 1-line sticky header threshold",
            pe.off_to_va(s32_off),
            s32_off,
            b"\x48\x8d\x7b\x02",
            b"\x48\x8d\x7b\x01",
        )
    )

    spa_s, spa_e = funcs["stickyPromptAt"]
    s33_hits = [
        o
        for o in range(spa_s, min(spa_e, spa_s + 0x40))
        if data[o : o + 3] == b"\x48\x83\xfb" and data[o + 3] in (0x02, 0x01) and data[o + 4] == 0x73
    ]
    if len(s33_hits) != 1:
        raise RuntimeError(f"stickyPromptAt Site 33: expected 1 bounds cmp, found {len(s33_hits)}")
    s33_off = s33_hits[0]
    sites.append(
        PatchSite(
            "palette-typography",
            "model.(*ConversationModel).stickyPromptAt -> 1-line sticky header click hit-test",
            pe.off_to_va(s33_off),
            s33_off,
            b"\x48\x83\xfb\x02",
            b"\x48\x83\xfb\x01",
        )
    )

    # 34. SetTerminalBackground -> live Dark(237)/Light(254) bg_byte update + tail jmp RerenderAll
    stb_s, stb_e = funcs["SetTerminalBackground"]
    slot34_anchor = find_unique_anchor(data, (stb_s, stb_s + 0x60), b"\x88\x54\x24", "SetTerminalBackground term_bg slot")
    term_bg_slot = data[slot34_anchor + 3]
    stb_tail_hits: list[tuple[int, int]] = []
    for o in range(stb_e - 0x80, stb_e - 10):
        for span in (10, 11, 12):
            if o + span + 2 > stb_e or data[o + span : o + span + 2] != b"\x48\x89":
                continue
            pad = span - 10
            is_stock = (
                data[o : o + 3] == b"\x48\x89\xc8"
                and data[o + 3 : o + 3 + pad] in (b"", b"\x90", b"\x66\x90", b"\x90\x90")
                and data[o + 3 + pad] == 0xE8
                and data[o + span - 2 : o + span] == b"\xc9\xc3"
            )
            is_patched = (
                data[o : o + 5] == b"\x0f\xb6\x54\x24" + bytes([term_bg_slot])
                and data[o + 5] == 0xE9
                and data[o + 10 : o + span] == nops(pad)
            )
            if is_stock or is_patched:
                stb_tail_hits.append((o, span))
                break
    if len(stb_tail_hits) != 1:
        raise RuntimeError(f"SetTerminalBackground Site 34: expected 1 epilogue tail, found {len(stb_tail_hits)}")
    s34a_off, s34a_span = stb_tail_hits[0]
    s34a_va = pe.off_to_va(s34a_off)

    stb_leaf_off = layout["stb_leaf"]
    stb_leaf_va = pe.off_to_va(stb_leaf_off)
    rerender_va = pe.off_to_va(funcs["RerenderAll"][0])

    s34a_patched = bytes([0x0F, 0xB6, 0x54, 0x24, term_bg_slot]) + encode_jmp_rel32(s34a_va + 5, stb_leaf_va) + nops(s34a_span - 10)
    assert len(s34a_patched) == s34a_span
    sites.append(
        PatchSite(
            "palette-typography",
            "store.(*Manager).SetTerminalBackground -> tail-jump into bg_byte + RerenderAll leaf",
            s34a_va,
            s34a_off,
            recoverable(data, s34a_off, s34a_patched),
            s34a_patched,
        )
    )

    stb_leaf_ops = [
        b"\xb0\xed",                  # mov al, 237 (Dark)
        b"\x41\xb0\xfe",              # mov r8b, 254 (Light)
        b"\x80\xfa\x01",              # cmp dl, 1
        b"\x41\x0f\x45\xc0",          # cmovne eax, r8d
        ("rip_mem", b"\x88\x05", bg_byte_va),  # mov byte [rip + bg_byte_va], al
        b"\x48\x89\xc8",              # mov rax, rcx (Manager*)
        b"\xc9",                      # leave
        ("jmp32", rerender_va),       # tail-call RerenderAll(m)
    ]
    stb_leaf_code = assemble_x64(stb_leaf_va, stb_leaf_ops)
    if len(stb_leaf_code) > STB_LEAF_ROOM:
        raise RuntimeError(f"SetTerminalBackground leaf ({len(stb_leaf_code)}B) exceeds {STB_LEAF_ROOM}B")
    sites.append(
        PatchSite(
            "palette-typography",
            "halloween.paint -> SetTerminalBackground adaptive bg_byte (237/254) + RerenderAll leaf",
            stb_leaf_va,
            stb_leaf_off,
            recoverable(data, stb_leaf_off, stb_leaf_code),
            stb_leaf_code,
        )
    )

    return tuple(sites)


# ---------------------------------------------------------------------------
# Group: color-scheme (Sites #41-#47: DEC 2031 + OSC 11 live switching)
# ---------------------------------------------------------------------------

def _find_mode_string_load(
    data: bytes | bytearray, pe: PEInfo, func_bounds: tuple[int, int], suffix: bytes, label: str
) -> tuple[int, int]:
    """Return `(lea_off, str_off)` loading `ESC[?1004<suffix>` or `ESC[?2031<suffix>` inside `func_bounds`."""
    wanted = (b"\x1b[?" + FOCUS_MODE + suffix, b"\x1b[?" + COLOR_SCHEME_MODE + suffix)
    hits: list[tuple[int, int]] = []
    for off, _, _, tva in find_rip_leas(data, pe, func_bounds):
        toff = pe.try_va_to_off(tva)
        if toff is not None and bytes(data[toff : toff + 8]) in wanted:
            hits.append((off, toff))
    if len(hits) != 1:
        raise RuntimeError(f"{label}: expected 1 focus/scheme mode load, found {len(hits)}")
    return hits[0]


def _resolve_mode_guard(
    data: bytes | bytearray, pe: PEInfo, func_bounds: tuple[int, int], suffix: bytes, label: str
) -> tuple[PatchSite, int]:
    """Locate `cmp byte [reg+0x61], 0; je <skip>` before mode string write and NOP the 2B `je`."""
    lea_off, str_off = _find_mode_string_load(data, pe, func_bounds, suffix, label)
    guard_offs: list[int] = []
    for o in range(max(func_bounds[0], lea_off - 32), lea_off):
        if data[o : o + 5] == b"\x41\x80\x7a\x61\x00":
            g = o + 5
        elif data[o : o + 4] == b"\x80\x7a\x61\x00" and (o == 0 or data[o - 1] != 0x41):
            g = o + 4
        else:
            continue
        if data[g] == 0x74 or data[g : g + 2] == b"\x90\x90":
            guard_offs.append(g)
    if len(guard_offs) != 1:
        raise RuntimeError(f"{label}: expected 1 ReportFocus guard `je` before mode write, found {len(guard_offs)}")
    g_off = guard_offs[0]
    mode = "enable" if suffix == b"h" else "disable"
    g_patched = b"\x90\x90"
    return (
        PatchSite(
            "color-scheme",
            f"{label} -> always {mode} the reporting mode",
            pe.off_to_va(g_off),
            g_off,
            recoverable(data, g_off, g_patched),
            g_patched,
        ),
        str_off,
    )


def _resolve_first_frame_guard(
    data: bytes | bytearray, pe: PEInfo, func_bounds: tuple[int, int]
) -> PatchSite:
    """In `renderer.flush`, replace `jne <enable_block>` with unconditional `jmp <enable_block>`."""
    label = "tea.(*cursedRenderer).flush"
    lea_off, _ = _find_mode_string_load(data, pe, func_bounds, b"h", label)
    enable_off = lea_off - 8  # `mov rdx, [rax+0x38]; mov rax, [rdx+0x10]`
    if data[enable_off : enable_off + 8] != b"\x48\x8b\x50\x38\x48\x8b\x42\x10":
        raise RuntimeError(f"{label}: unexpected enable block prologue before 1004h load")
    enable_va = pe.off_to_va(enable_off)
    guards: list[int] = []
    for off in range(func_bounds[0], func_bounds[1] - 2):
        if data[off] in (0x75, 0xEB):
            disp = struct.unpack_from("<b", data, off + 1)[0]
            if pe.off_to_va(off + 2) + disp == enable_va:
                guards.append(off)
    if len(guards) != 1:
        raise RuntimeError(f"{label}: expected 1 jump into focus-enable block, found {len(guards)}")
    g_off = guards[0]
    g_va = pe.off_to_va(g_off)
    g_patched = encode_jmp_rel8(g_va, enable_va)
    return PatchSite(
        "color-scheme",
        f"{label} -> enable the reporting mode on the first frame",
        g_va,
        g_off,
        recoverable(data, g_off, g_patched),
        g_patched,
    )


def _resolve_color_scheme_sites(
    data: bytes | bytearray, pe: PEInfo, funcs: dict[str, tuple[int, int]]
) -> tuple[PatchSite, ...]:
    """Sites #41-#47: enable DEC mode 2031 and translate dark/light events into OSC 11 background queries."""
    s41, set_off = _resolve_mode_guard(data, pe, funcs["rendererStart"], b"h", "tea.(*cursedRenderer).start")
    s42, reset_off = _resolve_mode_guard(data, pe, funcs["rendererClose"], b"l", "tea.(*cursedRenderer).close")
    s43 = _resolve_first_frame_guard(data, pe, funcs["rendererFlush"])

    s44, s45 = (
        PatchSite(
            "color-scheme",
            f"ansi focus mode string -> DEC 2031 ({name})",
            pe.off_to_va(off),
            off,
            b"\x1b[?" + FOCUS_MODE + suffix,
            b"\x1b[?" + COLOR_SCHEME_MODE + suffix,
        )
        for name, off, suffix in (("enable", set_off, b"h"), ("disable", reset_off, b"l"))
    )

    bg_msg_va, zerobase_va, find_zero_struct_type = _go_type_lookup(data, pe, funcs)
    dark_va = find_zero_struct_type(b"*uv.DarkColorSchemeEvent")
    light_va = find_zero_struct_type(b"*uv.LightColorSchemeEvent")

    ti_s, ti_e = funcs["translateInputEvent"]
    tbz_off = find_unique_anchor(data, (ti_s, min(ti_e, ti_s + 0x50)), b"\x48\x85\xdb", "translateInputEvent test rbx, rbx")
    je_off = tbz_off + 3
    dec = decode_jcc_target(data, je_off, pe.off_to_va(je_off))
    if dec is None or dec[0] != 0x4:  # je <default>
        raise RuntimeError("translateInputEvent: leading `je <default>` not found")
    default_va = dec[2]
    default_off = pe.va_to_off(default_va)
    if data[default_off + 6 : default_off + 8] != b"\xc9\xc3":
        raise RuntimeError("translateInputEvent: default epilogue is not 6B + `leave; ret`")
    epi_va = default_va + 6

    layout = _gemini_fill(pe, funcs)[3]
    leaf_off = layout["color_scheme_leaf"]
    leaf_va = pe.off_to_va(leaf_off)

    leaf_ops = [
        ("lea64", (0x48, 0x15), dark_va),     # lea rdx, [rip + dark_va]
        b"\x48\x39\xd3",                      # cmp rbx, rdx
        ("jcc8", 0x4, ".hit"),                # je .hit
        ("lea64", (0x48, 0x15), light_va),    # lea rdx, [rip + light_va]
        b"\x48\x39\xd3",                      # cmp rbx, rdx
        ("jcc8", 0x4, ".hit"),                # je .hit
        b"\x48\x89\xd8",                      # mov rax, rbx
        b"\x48\x89\xcb",                      # mov rbx, rcx
        ("jmp32", epi_va),
        ".hit",
        ("lea64", (0x48, 0x05), bg_msg_va),   # lea rax, [rip + bg_msg_va]
        ("lea64", (0x48, 0x1D), zerobase_va), # lea rbx, [rip + zerobase_va]
        ("jmp32", epi_va),
    ]
    leaf_code = assemble_x64(leaf_va, leaf_ops)
    if len(leaf_code) > COLOR_SCHEME_LEAF_ROOM:
        raise RuntimeError(f"color-scheme leaf ({len(leaf_code)}B) exceeds {COLOR_SCHEME_LEAF_ROOM}B")

    s46_patched = encode_jmp_rel32(default_va, leaf_va) + NOP
    return (
        s41,
        s42,
        s43,
        s44,
        s45,
        PatchSite(
            "color-scheme",
            "tea.(*Program).translateInputEvent -> light/dark notification becomes an OSC 11 background query",
            default_va,
            default_off,
            recoverable(data, default_off, s46_patched),
            s46_patched,
        ),
        PatchSite(
            "color-scheme",
            "halloween.paint -> color-scheme event matcher leaf",
            leaf_va,
            leaf_off,
            recoverable(data, leaf_off, leaf_code),
            leaf_code,
        ),
    )


# ---------------------------------------------------------------------------
# Group: code-theme (Sites #58a-#58f: Chroma dark comment fix & adaptive light mode)
# ---------------------------------------------------------------------------

def _resolve_code_theme_sites(
    data: bytes | bytearray, pe: PEInfo, funcs: dict[str, tuple[int, int]]
) -> tuple[PatchSite, ...]:
    """Sites #58a-#58f: flicker-free dark comments and adaptive light-mode code syntax highlighting."""
    ro = pe.section(".rdata")
    ro_lo, ro_hi = ro.raw_ptr, ro.raw_ptr + ro.raw_size

    # 58a. chroma `native` style comment gray #999999 -> #979797
    nat_s = data.find(b'<style name="native">', ro_lo, ro_hi)
    nat_e = data.find(b"</style>", nat_s, ro_hi) if nat_s >= 0 else -1
    if nat_s < 0 or nat_e < 0:
        raise RuntimeError("chroma `native` style not found in .rdata")
    hits_58a = [o for needle in CODE_COMMENT_GRAY for o in find_all(data, needle, (nat_s, nat_e))]
    if len(hits_58a) != 1:
        raise RuntimeError(f"chroma `native` style: expected 1 comment gray entry, found {len(hits_58a)}")
    s58a_off = hits_58a[0]
    stock_58a, patched_58a = CODE_COMMENT_GRAY
    s58a = PatchSite(
        "code-theme",
        "chroma `native` style -> comments #979797, nearest 246 alone (no 246/247 coin flip)",
        pe.off_to_va(s58a_off),
        s58a_off,
        stock_58a,
        patched_58a,
    )

    bg_byte_va = halloween_logo_slices(data, pe, funcs)[0][2] + 23
    gh_off = data.find(b"github", ro_lo, ro_hi)
    lt_off = data.find(b"light", ro_lo, ro_hi)
    if gh_off < 0 or lt_off < 0:
        raise RuntimeError("code-theme: `github` or `light` missing from .rdata")
    github_va = pe.off_to_va(gh_off)
    light_va = pe.off_to_va(lt_off)

    layout = _gemini_fill(pe, funcs)[3]
    cave_off = layout["code_theme_leaf"]
    cave_va = pe.off_to_va(cave_off)
    qh_va = pe.off_to_va(funcs["quickHighlight"][0])
    ss_va = pe.off_to_va(funcs["sharedStyles"][0])

    cb_leaf_off = cave_off
    hc_leaf_off = cb_leaf_off + 0x50
    mk_leaf_off = hc_leaf_off + 0x50
    mc_leaf_off = mk_leaf_off + 0x30
    if mc_leaf_off + 0x40 > cave_off + CODE_THEME_LEAF_ROOM:
        raise RuntimeError("code-theme leaf offsets exceed CODE_THEME_LEAF_ROOM")
    cb_leaf_va = pe.off_to_va(cb_leaf_off)
    hc_leaf_va = pe.off_to_va(hc_leaf_off)
    mk_leaf_va = pe.off_to_va(mk_leaf_off)
    mc_leaf_va = pe.off_to_va(mc_leaf_off)

    # 58c. ansi.(*CodeBlockElement).Render -> call quick.Highlight / cb_leaf
    cb_s, cb_e = funcs["codeBlockRender"]
    cb_calls = [o for o in range(cb_s, cb_e - 5) if decode_rel32(data, o, pe.off_to_va(o), 0xE8) in (qh_va, cb_leaf_va)]
    if len(cb_calls) != 1:
        raise RuntimeError(f"CodeBlockElement.Render: expected 1 quick.Highlight call, found {len(cb_calls)}")
    s58c_off = cb_calls[0]
    s58c_va = pe.off_to_va(s58c_off)

    # 58d. render.HighlightCode -> call render.SharedStyles / hc_leaf
    hc_s, hc_e = funcs["highlightCode"]
    hc_calls = [o for o in range(hc_s, hc_e - 5) if decode_rel32(data, o, pe.off_to_va(o), 0xE8) in (ss_va, hc_leaf_va)]
    if len(hc_calls) != 1:
        raise RuntimeError(f"render.HighlightCode: expected 1 SharedStyles call, found {len(hc_calls)}")
    s58d_off = hc_calls[0]
    s58d_va = pe.off_to_va(s58d_off)

    # 58e. render.newMarkdownInputs -> themeGen load + stack spill (`8B` site)
    nmi_s, nmi_e = funcs["newMarkdownInputs"]
    nmi_anchor = b"\x48\x85\xd2\x75\x07\x48\x8d\x15"
    nmi_a = find_unique_anchor(data, (nmi_s, nmi_e), nmi_anchor, "newMarkdownInputs themeGen")
    s58e_off = nmi_a + 12  # skip nmi_anchor (8B) + rel32 (4B) of `lea rdx, [rip+...]`
    s58e_va = pe.off_to_va(s58e_off)
    if data[s58e_off : s58e_off + 7] == b"\x48\x8b\x12\x48\x89\x54\x24":
        nmi_spill = data[s58e_off + 7]
        s58e_orig: bytes | None = bytes(data[s58e_off : s58e_off + 8])
    elif data[s58e_off] == 0xE9 and data[s58e_off + 5 : s58e_off + 8] == b"\x90\x90\x90":
        idx_sp = data.find(b"\x48\x89\x54\x24", mk_leaf_off, mc_leaf_off)
        if idx_sp == -1:
            raise RuntimeError("newMarkdownInputs: cannot recover themeGen spill slot from patched leaf")
        nmi_spill = data[idx_sp + 4]
        s58e_orig = None
    else:
        raise RuntimeError("newMarkdownInputs: unexpected bytes at themeGen load")

    # 58f. render.(*markdownCache).render -> load cache.themeGen `[rsp+disp32]` + `cmp [rdx], rsi` (11B site)
    mcr_s, mcr_e = funcs["markdownCacheRender"]
    mcr_a = find_unique_anchor(data, (mcr_s, mcr_e), nmi_anchor, "markdownCache.render themeGen")
    s58f_off = mcr_a + 12  # skip nmi_anchor (8B) + rel32 (4B) of `lea rdx, [rip+...]`
    s58f_va = pe.off_to_va(s58f_off)
    if data[s58f_off : s58f_off + 4] == b"\x48\x8b\xb4\x24" and data[s58f_off + 8 : s58f_off + 11] == b"\x48\x39\x32":
        mcr_gen_slot = struct.unpack_from("<I", data, s58f_off + 4)[0]
        s58f_orig: bytes | None = bytes(data[s58f_off : s58f_off + 11])
    elif data[s58f_off] == 0xE9 and data[s58f_off + 5 : s58f_off + 11] == nops(6):
        if data[mc_leaf_off : mc_leaf_off + 4] != b"\x48\x8b\xb4\x24":
            raise RuntimeError("markdownCache.render: cannot recover themeGen stack slot from patched leaf")
        mcr_gen_slot = struct.unpack_from("<I", data, mc_leaf_off + 4)[0]
        s58f_orig = None
    else:
        raise RuntimeError("markdownCache.render: unexpected bytes at themeGen check")

    # 1) cb_leaf: stack `style.ptr` at `[rsp+8]`, `style.len` at `[rsp+16]` after `call cb_leaf`
    cb_leaf = assemble_x64(
        cb_leaf_va,
        [
            b"\x48\x83\x7c\x24\x10\x06",              # cmp qword [rsp+0x10], 6
            ("jcc8", 0x5, ".pass"),                   # jne .pass
            b"\x80\x3d" + struct.pack("<i", bg_byte_va - (cb_leaf_va + 8 + 7)) + b"\xfe",
            ("jcc8", 0x5, ".pass"),
            b"\x4c\x8b\x5c\x24\x08",                  # mov r11, [rsp+0x8]
            b"\x41\x81\x3b\x6e\x61\x74\x69",          # cmp dword [r11], 'nati'
            ("jcc8", 0x5, ".pass"),
            b"\x66\x41\x81\x7b\x04\x76\x65",          # cmp word [r11+4], 've'
            ("jcc8", 0x5, ".pass"),
            ("lea64", (0x4C, 0x1D), github_va),       # lea r11, [rip + github_va]
            b"\x4c\x89\x5c\x24\x08",                  # mov [rsp+0x8], r11
            ".pass",
            ("jmp32", qh_va),
        ],
    )

    # 2) hc_leaf: `schemeName.ptr` in `rax`, `schemeName.len` in `rbx`
    hc_leaf = assemble_x64(
        hc_leaf_va,
        [
            b"\x48\x83\xfb\x08",                      # cmp rbx, 8
            ("jcc8", 0x5, ".pass"),
            b"\x80\x3d" + struct.pack("<i", bg_byte_va - (hc_leaf_va + 6 + 7)) + b"\xfe",
            ("jcc8", 0x5, ".pass"),
            b"\x49\xb9" + b"terminal",                # movabs r9, "terminal"
            b"\x4c\x39\x08",                          # cmp [rax], r9
            ("jcc8", 0x5, ".pass"),
            ("lea64", (0x48, 0x05), light_va),        # lea rax, [rip + light_va]
            b"\xbb\x05\x00\x00\x00",                  # mov ebx, 5
            ".pass",
            ("jmp32", ss_va),
        ],
    )

    # 3) mk_leaf
    mk_leaf = assemble_x64(
        mk_leaf_va,
        [
            b"\x48\x8b\x12",                          # mov rdx, [rdx]
            b"\x80\x3d" + struct.pack("<i", bg_byte_va - (mk_leaf_va + 3 + 7)) + b"\xfe",
            b"\x0f\x94\xc1",                          # sete cl
            b"\x48\x0f\xb6\xc9",                      # movzx rcx, cl
            b"\x48\xc1\xe1\x3f",                      # shl rcx, 63
            b"\x48\x31\xca",                          # xor rdx, rcx
            b"\x48\x89\x54\x24" + bytes([nmi_spill]), # mov [rsp+nmi_spill], rdx
            ("jmp32", s58e_va + 8),
        ],
    )

    # 4) mc_leaf
    mc_leaf = assemble_x64(
        mc_leaf_va,
        [
            b"\x48\x8b\xb4\x24" + struct.pack("<I", mcr_gen_slot),  # mov rsi, [rsp+mcr_gen_slot]
            b"\x4c\x8b\x02",                          # mov r8, [rdx]
            b"\x80\x3d" + struct.pack("<i", bg_byte_va - (mc_leaf_va + 11 + 7)) + b"\xfe",
            b"\x41\x0f\x94\xc1",                      # sete r9b
            b"\x4d\x0f\xb6\xc9",                      # movzx r9, r9b
            b"\x49\xc1\xe1\x3f",                      # shl r9, 63
            b"\x4d\x31\xc8",                          # xor r8, r9
            b"\x49\x39\xf0",                          # cmp r8, rsi
            ("jmp32", s58f_va + 11),
        ],
    )

    if (
        len(cb_leaf) > hc_leaf_off - cb_leaf_off
        or len(hc_leaf) > mk_leaf_off - hc_leaf_off
        or len(mk_leaf) > mc_leaf_off - mk_leaf_off
        or len(mc_leaf) > (cave_off + CODE_THEME_LEAF_ROOM) - mc_leaf_off
    ):
        raise RuntimeError(
            f"code-theme leaf overflow: cb={len(cb_leaf)}, hc={len(hc_leaf)}, mk={len(mk_leaf)}, mc={len(mc_leaf)}"
        )

    cave_blob = (
        cb_leaf + nops((hc_leaf_off - cb_leaf_off) - len(cb_leaf))
        + hc_leaf + nops((mk_leaf_off - hc_leaf_off) - len(hc_leaf))
        + mk_leaf + nops((mc_leaf_off - mk_leaf_off) - len(mk_leaf))
        + mc_leaf
    )

    s58e_patched = encode_jmp_rel32(s58e_va, mk_leaf_va) + nops(3)
    s58f_patched = encode_jmp_rel32(s58f_va, mc_leaf_va) + nops(6)

    return (
        s58a,
        PatchSite(
            "code-theme",
            "halloween.paint -> adaptive light/dark code-theme & markdown-cache leaves",
            cave_va,
            cave_off,
            recoverable(data, cave_off, cave_blob),
            cave_blob,
        ),
        PatchSite(
            "code-theme",
            "ansi.(*CodeBlockElement).Render -> adaptive `github` Chroma theme on light terminals",
            s58c_va,
            s58c_off,
            encode_call_rel32(s58c_va, qh_va),
            encode_call_rel32(s58c_va, cb_leaf_va),
        ),
        PatchSite(
            "code-theme",
            "render.HighlightCode -> adaptive `light` (`github`) code preview on light terminals",
            s58d_va,
            s58d_off,
            encode_call_rel32(s58d_va, ss_va),
            encode_call_rel32(s58d_va, hc_leaf_va),
        ),
        PatchSite(
            "code-theme",
            "render.newMarkdownInputs -> include light/dark polarity in markdownCache key",
            s58e_va,
            s58e_off,
            s58e_orig,
            s58e_patched,
        ),
        PatchSite(
            "code-theme",
            "render.(*markdownCache).render -> verify light/dark polarity before caching markdown",
            s58f_va,
            s58f_off,
            s58f_orig,
            s58f_patched,
        ),
    )
