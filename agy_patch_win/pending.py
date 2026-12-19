"""Windows x86-64 pending-line, spinner, verbs, and tool-marks resolvers."""

from __future__ import annotations

import struct

from .caves import (
    ELAPSED_CODE_ROOM,
    ELAPSED_DATA_BUDGET,
    FUNC_FLAG_CAVE,
    GAP_LEAF_ROOM,
    LIGHT_LEAF_ROOM,
    VERB_LEAF_ROOM,
    halloween_logo_slices,
    paint_cave_layout,
    pclntab_func_flag_offset,
)
from .pe import PEInfo
from .symbols import all_known_symbols
from .x64 import (
    NOP,
    PatchSite,
    assemble_x64,
    decode_jcc_target,
    decode_rel32,
    encode_call_rel32,
    encode_jcc_rel8,
    encode_jmp_rel8,
    encode_jmp_rel32,
    encode_rip_lea,
    find_all,
    find_calls_to,
    find_rip_leas,
    go_frame_size,
    nops,
    recoverable,
)

from agy_patch.pending import (
    EFFORT_PHRASE,
    EFFORT_WORDS,
    ELAPSED_EMPTY_FORMAT,
    ELAPSED_FORMAT,
    ELAPSED_LONG_THOUGHT,
    ELAPSED_STATES,
    ELLIPSIS,
    GEMINI_BAND_DARK,
    GEMINI_BAND_LIGHT,
    GEMINI_BLUE,
    GEMINI_PURPLE,
    GEMINI_ROSE,
    LABEL_RESERVE,
    LONG_TURN,
    PENDING_LIGHT_STEP,
    PENDING_VERBS,
    SPINNER_BREATH,
    SPINNER_STOCK_FRAMES,
    STAGE_SECONDS,
    STATUS_RESERVE,
    SWARM_MARK,
    TOOL_MARK_FUNCS,
    TOOL_MARKS,
    TURN_STAGES,
)

UNIX_TO_INT = 0xE7791F700
WALL_TO_UNIX_DELTA = 0x9FE07780  # UNIX_TO_INT - wall_to_int (0xe7791f700 - 0xdd7b17f80)


def _breath_frame(glyph: str, light: float, hue: float) -> bytes:
    mix = lambda a, b, t: tuple(round(x + (y - x) * t) for x, y in zip(a, b))
    rgb = lambda h: ((h >> 16) & 255, (h >> 8) & 255, h & 255)
    tone = mix(rgb(GEMINI_BLUE), rgb(GEMINI_PURPLE), hue)
    r, g, b = mix((0, 0, 0), tone, light / 0.5) if light < 0.5 else mix(tone, (255, 255, 255), (light - 0.5) * 0.9)
    return f"\x1b[38;2;{r};{g};{b}m{glyph}\x1b[m ".encode()


def _turn_color(t: float) -> tuple[int, int, int]:
    rgb = lambda h: ((h >> 16) & 255, (h >> 8) & 255, h & 255)
    a, b, u = (GEMINI_BLUE, GEMINI_PURPLE, t * 2) if t <= 0.5 else (GEMINI_PURPLE, GEMINI_ROSE, t * 2 - 1)
    return tuple(round(x + (y - x) * u) for x, y in zip(rgb(a), rgb(b)))


def _gemini_fill(
    pe: PEInfo, funcs: dict[str, tuple[int, int]]
) -> tuple[int, bytes, dict, dict[str, int]]:
    """Build shared read-only tables at `halloween.paint` start and compute cave layout."""
    frames = list(dict.fromkeys(_breath_frame(*f) for f in SPINNER_BREATH))
    colors = [c.encode() for c in GEMINI_BAND_DARK + GEMINI_BAND_LIGHT]
    rgba = b"".join(bytes((*_turn_color(i / (TURN_STAGES - 1)), 255)) for i in range(TURN_STAGES))
    verbs = b"".join((bytes([len(v)]) + v.encode()).ljust(16, b"\x00") for v in PENDING_VERBS)
    marks = [*(m.encode() for m in TOOL_MARKS.values()), SWARM_MARK.encode()]
    ell_bytes = ELLIPSIS.encode() + b"\x00"
    nl3_bytes = b"\n\n\n\x00"
    raw = verbs + rgba + b"".join(frames) + b"".join(colors) + b"".join(marks) + ell_bytes + nl3_bytes
    blob = raw.ljust((len(raw) + 15) & ~0xF, b"\x00")
    layout = paint_cave_layout(funcs, len(blob))
    paint_va = pe.off_to_va(layout["paint_start"])
    at: dict = {"verbs": paint_va, "rgba": paint_va + len(verbs)}
    pos = at["rgba"] + len(rgba)
    for x in frames + colors + marks:
        at[x] = pos
        pos += len(x)
    at[ELLIPSIS.encode()] = pos
    pos += len(ell_bytes)
    at[b"\n\n\n"] = pos
    at[b"\n\n"] = pos + 1
    return layout["paint_start"], blob, at, layout


def _turn_start(
    data: bytes | bytearray, pe: PEInfo, rf: tuple[int, int]
) -> tuple[int, int, int]:
    """Locate `(cmp_off, stamp_off, start_field_off)` inside `refreshActivityLabel`."""
    hits: list[tuple[int, int]] = []
    for off in range(rf[0], rf[1] - 8):
        if data[off : off + 3] == b"\x48\x83\xfa" and data[off + 3] in (7, 0) and data[off + 4] in (0x74, 0x75):
            if data[off + 3] == 7 and data[off + 4] == 0x74:
                stamp_off = off + 6 + struct.unpack_from("<b", data, off + 5)[0]
                hits.append((off, stamp_off))
            elif data[off + 3] == 0 and data[off + 4] == 0x75:
                stamp_off = off + 6 + struct.unpack_from("<b", data, off + 5)[0]
                hits.append((off, stamp_off))
    if len(hits) != 1:
        raise RuntimeError(f"refreshActivityLabel: expected 1 Compacting test, found {len(hits)}")
    cmp_off, stamp_off = hits[0]
    # Look right before stamp_off (`movups [r8+disp32], xmm15` -> `45 0f 11 b8 <disp32>`)
    start_field = None
    for off in range(cmp_off + 6, min(rf[1] - 7, stamp_off)):
        if data[off : off + 4] == b"\x45\x0f\x11\xb8":
            start_field = struct.unpack_from("<I", data, off + 4)[0]
            break
    if start_field is None:
        raise RuntimeError("refreshActivityLabel: could not extract turnStart field offset")
    return cmp_off, stamp_off, start_field


def _extract_rgba_types(data: bytes | bytearray, pe: PEInfo, funcs: dict[str, tuple[int, int]]) -> tuple[int, int]:
    """Extract `(rgba_type_va, rgba_itab_va)` from `lipgloss.Color`."""
    lc = funcs["lipglossColor"]
    leas = find_rip_leas(data, pe, lc)
    # Pattern: `lea rax, [rip -> type]` (`48 8d 05`), `lea rbx, [rsp+...]`, `call convT*`, `mov rbx, rax`, `lea rax, [rip -> itab]` (`48 8d 05`)
    for idx, (off, rex, modrm, tva) in enumerate(leas):
        if rex == 0x48 and modrm == 0x05 and data[off + 7 : off + 11] == b"\x48\x8d\x5c\x24":
            if data[off + 12] == 0xE8 and data[off + 17 : off + 23] == b"\x48\x89\xc3\x48\x8d\x05":
                itab_va = pe.off_to_va(off + 27) + struct.unpack_from("<i", data, off + 23)[0]
                return tva, itab_va
    raise RuntimeError("lipgloss.Color: could not locate color.RGBA type and itab")


def _extract_pending_deco_slots(
    data: bytes | bytearray, pe: PEInfo, pv: tuple[int, int], pd_call: int, concat3_va: int
) -> dict[str, int | bool]:
    """Extract `pendingLineLayout` spill slots and branch offsets around `pendingDecoration`.

    Go grows the frame for the v1.6.0 idle warning path, so the `ok` byte spill
    can move beyond the signed-disp8 window.  Accept both `movzx ecx,[rsp+u8]`
    and the disp32 form emitted by the stock binary.
    """

    def find_ok_slot(lo: int, hi: int) -> tuple[int, bool] | None:
        short_idx = data.find(b"\x0f\xb6\x4c\x24", lo, hi)
        if short_idx >= 0:
            return data[short_idx + 4], False
        wide_idx = data.find(b"\x0f\xb6\x8c\x24", lo, hi)
        if wide_idx >= 0:
            return struct.unpack_from("<I", data, wide_idx + 4)[0], True
        return None
    # Expect optional alignment NOPs then `test rbx, rbx; jne join` (`48 85 db 75 <rel8>`) after `pd_call + 5`
    test_off = None
    for cand in range(pd_call + 5, min(pv[1] - 5, pd_call + 13)):
        if data[cand : cand + 4] == b"\x48\x85\xdb\x75":
            test_off = cand
            break
    if test_off is None:
        raise RuntimeError("pendingLineLayout: expected `test rbx, rbx; jne join` after pendingDecoration")
    tail_off = test_off + 5
    join_off = tail_off + struct.unpack_from("<b", data, test_off + 4)[0]

    # Check if `join_off` is already patched (`e9 <rel32> 90 90 90`)
    if data[join_off] == 0xE9 and data[join_off + 5 : join_off + 8] == nops(3):
        # Parse from patched `tail` (`tail_off`) and `gap_leaf`!
        if data[tail_off : tail_off + 4] != b"\x4c\x8b\x84\x24":
            raise RuntimeError("pendingLineLayout: unexpected patched tail start")
        len_slot = struct.unpack_from("<I", data, tail_off + 4)[0]
        ok_info = find_ok_slot(tail_off, join_off)
        isp_idx = data.find(b"\x80\xbc\x24", tail_off, join_off)
        if ok_info is None or isp_idx < 0:
            raise RuntimeError("pendingLineLayout: missing ok/is_pending slots in patched tail")
        ok_slot, ok_disp32 = ok_info
        is_pending_slot = struct.unpack_from("<I", data, isp_idx + 3)[0]
        after_deco_off = isp_idx + 10 + struct.unpack_from("<b", data, isp_idx + 9)[0]
        leaf_off = pe.va_to_off(decode_rel32(data, join_off, pe.off_to_va(join_off), 0xE9))
        # Read rows_slot and ptr_slot from leaf
        rows_idx = data.find(b"\x48\x89\x8c\x24", leaf_off, leaf_off + 40)
        ptr_idx = data.find(b"\x4c\x8b\x84\x24", leaf_off, leaf_off + 60)
        if rows_idx < 0 or ptr_idx < 0:
            raise RuntimeError("pendingLineLayout: missing rows/ptr slots in gap_leaf")
        rows_slot = struct.unpack_from("<I", data, rows_idx + 4)[0]
        ptr_slot = struct.unpack_from("<I", data, ptr_idx + 4)[0]
        c3_calls = [c for c in find_calls_to(data, pe, (join_off, join_off + 0x50), concat3_va)]
        if len(c3_calls) != 1:
            raise RuntimeError("pendingLineLayout: expected 1 concatstring3 after join")
        return {
            "tail_off": tail_off,
            "join_off": join_off,
            "after_deco_off": after_deco_off,
            "concat3_call_off": c3_calls[0],
            "rows_slot": rows_slot,
            "ptr_slot": ptr_slot,
            "len_slot": len_slot,
            "ok_slot": ok_slot,
            "ok_disp32": ok_disp32,
            "is_pending_slot": is_pending_slot,
        }

    # Stock layout:
    #   tail (`tail_off .. join_off`):
    #     `movzx edx, [rsp+is_pending_slot]` (`0f b6 94 24 <u32>`)
    #     `movzx ecx, [rsp+ok_slot]` (`0f b6 4c 24 <u8>`)
    #     ... `jmp after_deco` (`eb <rel8>`)
    isp_idx = data.find(b"\x0f\xb6\x94\x24", tail_off, join_off)
    ok_info = find_ok_slot(tail_off, join_off)
    if isp_idx < 0 or ok_info is None or data[join_off - 2] != 0xEB:
        raise RuntimeError("pendingLineLayout: unexpected stock empty-deco tail before join")
    is_pending_slot = struct.unpack_from("<I", data, isp_idx + 4)[0]
    ok_slot, ok_disp32 = ok_info
    after_deco_off = join_off + struct.unpack_from("<b", data, join_off - 1)[0]

    # Inside `join_off`:
    #   `mov [rsp+rows_slot], rcx` (`48 89 8c 24 <u32>`)
    #   `mov r8, [rsp+ptr_slot]` (`4c 8b 84 24 <u32>`)
    #   `mov r9, [rsp+len_slot]` (`4c 8b 8c 24 <u32>`)
    if data[join_off : join_off + 4] != b"\x48\x89\x8c\x24":
        raise RuntimeError("pendingLineLayout: join does not start with `mov [rsp+rows_slot], rcx`")
    rows_slot = struct.unpack_from("<I", data, join_off + 4)[0]
    c3_calls = [c for c in find_calls_to(data, pe, (join_off, join_off + 0x50), concat3_va)]
    if len(c3_calls) != 1:
        raise RuntimeError("pendingLineLayout: expected 1 concatstring3 in decoration join")
    ptr_idx = data.find(b"\x4c\x8b\x84\x24", join_off + 8, c3_calls[0])
    len_idx = data.find(b"\x4c\x8b\x8c\x24", join_off + 8, c3_calls[0])
    if ptr_idx < 0 or len_idx < 0:
        raise RuntimeError("pendingLineLayout: missing line ptr/len loads in decoration join")
    ptr_slot = struct.unpack_from("<I", data, ptr_idx + 4)[0]
    len_slot = struct.unpack_from("<I", data, len_idx + 4)[0]
    return {
        "tail_off": tail_off,
        "join_off": join_off,
        "after_deco_off": after_deco_off,
        "concat3_call_off": c3_calls[0],
        "rows_slot": rows_slot,
        "ptr_slot": ptr_slot,
        "len_slot": len_slot,
        "ok_slot": ok_slot,
        "ok_disp32": ok_disp32,
        "is_pending_slot": is_pending_slot,
    }


def _resolve_spinner_sites(
    data: bytes | bytearray, pe: PEInfo, funcs: dict[str, tuple[int, int]]
) -> tuple[PatchSite, ...]:
    """Breathing Gemini star, stage-colored running light, 100ms step, single gap row, and ping-pong window."""
    sites: list[PatchSite] = []
    pv = funcs["pendingLineLayout"]

    # 49a. Shared read-only tables in dead `halloween.paint`
    paint_off, blob, at, layout = _gemini_fill(pe, funcs)
    sites.append(
        PatchSite(
            "spinner",
            "halloween.paint -> breathing star frames, Gemini band, rgba table, verbs, marks, ellipsis",
            pe.off_to_va(paint_off),
            paint_off,
            recoverable(data, paint_off, blob),
            blob,
        )
    )

    # 49b. Halloween logo rows -> 24 breathing star frames
    frames = [_breath_frame(*f) for f in SPINNER_BREATH]
    rows = halloween_logo_slices(data, pe, funcs)
    table_va = rows[0][0]
    table_off = pe.va_to_off(table_va)
    table = b"".join(struct.pack("<QQ", at[f], len(f)) for f in frames)
    sites.append(
        PatchSite(
            "spinner",
            "halloween logo rows -> the breathing star's 24 frames",
            table_va,
            table_off,
            recoverable(data, table_off, table),
            table,
        )
    )

    # 49c. Spinner frame slice header in `.data` (match the 8 frame strings regardless of `.rdata` packing order)
    rdata = pe.section(".rdata")
    dsec = pe.section(".data")
    r_bounds = (rdata.raw_ptr, rdata.raw_ptr + rdata.raw_size)
    d_bounds = (dsec.raw_ptr, dsec.raw_ptr + dsec.raw_size)
    r_va_lo = rdata.va
    r_va_hi = rdata.va + rdata.raw_size
    frame_bytes = tuple(f.encode() for f in SPINNER_STOCK_FRAMES)
    arr_hits: list[int] = []
    for o0 in find_all(data, frame_bytes[0], r_bounds):
        for arr_off in find_all(data, struct.pack("<QQ", pe.off_to_va(o0), 4), d_bounds):
            if arr_off + 16 * len(frame_bytes) > d_bounds[1]:
                continue
            if all(
                (pair := struct.unpack_from("<QQ", data, arr_off + 16 * i))[1] == 4
                and r_va_lo <= pair[0] <= r_va_hi - 4
                and data[rdata.raw_ptr + (pair[0] - r_va_lo) : rdata.raw_ptr + (pair[0] - r_va_lo) + 4] == fb
                for i, fb in enumerate(frame_bytes)
            ):
                arr_hits.append(arr_off)
    if len(arr_hits) != 1:
        raise RuntimeError(f"Expected 1 braille frame table in .data, found {len(arr_hits)}")
    stock_hdr = struct.pack("<QQQ", pe.off_to_va(arr_hits[0]), 8, 8)
    our_hdr = struct.pack("<QQQ", table_va, len(frames), len(frames))
    hdr_hits = find_all(data, stock_hdr, d_bounds) + find_all(data, our_hdr, d_bounds)
    if len(hdr_hits) != 1:
        raise RuntimeError(f"Expected 1 spinner frame slice header in .data, found {len(hdr_hits)}")
    hdr_off = hdr_hits[0]
    sites.append(
        PatchSite(
            "spinner",
            "spinner frame slice -> 24 frames of the breathing star",
            pe.off_to_va(hdr_off),
            hdr_off,
            stock_hdr,
            our_hdr,
        )
    )

    # 49d. Unregister Halloween theme and logo, and mark dead `halloween.paint` with
    # abi.FuncFlagAsm | abi.FuncFlagTopFrame so Go async preemption and stack unwinding
    # never touch the shared executable leaf cave.
    h0 = funcs["halloweenInit0"]
    reg_leas = find_rip_leas(data, pe, h0)
    if len(reg_leas) != 2 or reg_leas[0][1:] != (0x48, 0x05, reg_leas[0][3]):
        pass
    itab_hits = [x for x in reg_leas if x[1] == 0x48 and x[2] == 0x05]
    val_hits = [x for x in reg_leas if x[1] == 0x48 and x[2] == 0x1D]
    if len(itab_hits) != 1 or len(val_hits) != 1:
        raise RuntimeError("halloween.init.0: expected 1 theme itab + 1 theme value LEA")
    theme_itab, theme_value = itab_hits[0][3], val_hits[0][3]
    tr_calls = find_calls_to(data, pe, h0, pe.off_to_va(funcs["themeRegister"][0]))
    if len(tr_calls) == 1:
        reg_call = tr_calls[0]
    else:
        nop_idx = data.find(nops(5), h0[0], h0[1])
        if nop_idx < 0:
            raise RuntimeError("halloween.init.0: could not locate theme.Register call")
        reg_call = nop_idx
    sites.append(
        PatchSite(
            "spinner",
            "halloween.init.0 -> Halloween is not registered (its logo rows hold the spinner frames)",
            pe.off_to_va(reg_call),
            reg_call,
            encode_call_rel32(pe.off_to_va(reg_call), pe.off_to_va(funcs["themeRegister"][0])),
            nops(5),
        )
    )
    h1_start, h1_end = funcs["halloweenInit1"]
    h1_head = bytes(data[h1_start : h1_start + 4])
    if h1_head not in (b"\x49\x3b\x66\x10", b"\xc3\x3b\x66\x10"):
        raise RuntimeError(f"halloween.init.1 no longer opens with its Go stack check ({h1_head.hex()})")
    if not any(
        (off := pe.try_va_to_off(tva)) is not None and data[off : off + 9] == b"halloween"
        for _, _, _, tva in find_rip_leas(data, pe, (h1_start + 4, h1_end))
    ):
        raise RuntimeError("halloween.init.1 no longer registers the 'halloween' logo key")
    sites.append(
        PatchSite(
            "spinner",
            "halloween.init.1 -> return early so 'halloween' is never registered in logo.registry",
            pe.off_to_va(h1_start),
            h1_start,
            b"\x49",
            b"\xc3",
        )
    )
    flag_off = pclntab_func_flag_offset(
        data,
        pe,
        funcs["halloweenPaint"][0],
        funcs["isAsyncSafePoint"],
        funcs["unwinderResolveInternal"],
    )
    sites.append(
        PatchSite(
            "spinner",
            "pclntab halloween.paint -> set abi.FuncFlagAsm|FuncFlagTopFrame (disable async preemption and SIGPROF unwind in leaf cave)",
            pe.off_to_va(flag_off),
            flag_off,
            b"\x00",
            bytes([FUNC_FLAG_CAVE]),
        )
    )

    # 49e. Gemini band colors in `halloween.halloween.RunningLight`
    hr = funcs["halloweenRunningLight"]
    band_hdrs: list[int] = []
    for off in range(hr[0], hr[1] - 7):
        if data[off : off + 3] == b"\x48\x8b\x05":
            tva = pe.off_to_va(off + 7) + struct.unpack_from("<i", data, off + 3)[0]
            toff = pe.try_va_to_off(tva)
            if toff is not None:
                ptr, n, cap = struct.unpack_from("<QQQ", data, toff)
                if n == cap == len(GEMINI_BAND_DARK) and pe.try_va_to_off(ptr) is not None:
                    band_hdrs.append(ptr)
    if len(band_hdrs) != 2:
        raise RuntimeError(f"halloween.RunningLight: expected 2 5-color slice tables, found {len(band_hdrs)}")
    # `test al, al; je dark`: first mov loads light band (`al != 0`), second loads dark band (`al == 0`)
    for hdr_ptr, band, mode in ((band_hdrs[0], GEMINI_BAND_LIGHT, "light"), (band_hdrs[1], GEMINI_BAND_DARK, "dark")):
        arr_off = pe.va_to_off(hdr_ptr)
        patched_band = b"".join(struct.pack("<QQ", at[c.encode()], len(c)) for c in band)
        sites.append(
            PatchSite(
                "spinner",
                f"halloween.RunningLight -> {mode} Gemini band colors",
                hdr_ptr,
                arr_off,
                recoverable(data, arr_off, patched_band),
                patched_band,
            )
        )

    # 49f. renderPendingLight -> always theme path as Halloween
    rp = funcs["renderPendingLight"]
    tr_va = pe.off_to_va(funcs["themerenderRunningLight"][0])
    rp_calls = find_calls_to(data, pe, rp, tr_va)
    if len(rp_calls) != 1:
        raise RuntimeError(f"renderPendingLight: expected 1 themerender.RunningLight call, found {len(rp_calls)}")
    test_off = None
    for off in range(max(rp[0], rp_calls[0] - 0x40), rp_calls[0] - 5):
        if data[off : off + 4] == b"\x48\x85\xf6\x74":
            rel = struct.unpack_from("<b", data, off + 4)[0]
            fb = off + 5 + rel
            if rp_calls[0] < fb < rp[1]:
                test_off, fb_off = off, fb
                break
        if data[off] == 0xEB and data[off + 2 : off + 5] == nops(3):
            rel = struct.unpack_from("<b", data, off + 1)[0]
            fb = off + 2 + rel
            if rp_calls[0] < fb < rp[1]:
                test_off, fb_off = off, fb
                break
    if test_off is None:
        raise RuntimeError("renderPendingLight: could not locate theme nil test")
    after_test_va = pe.off_to_va(test_off + 5)
    fb_va = pe.off_to_va(fb_off)
    gate_patched = encode_jmp_rel8(pe.off_to_va(test_off), fb_va) + nops(3)
    fb_patched = (
        encode_rip_lea(fb_va, theme_itab, 0x48, 0x35)        # lea rsi, [rip -> theme_itab]
        + encode_rip_lea(fb_va + 7, theme_value, 0x4C, 0x05)  # lea r8, [rip -> theme_value]
        + encode_jmp_rel8(fb_va + 14, after_test_va)
    )
    sites.append(
        PatchSite(
            "spinner",
            "model.(*ConversationModel).renderPendingLight -> always use theme path",
            pe.off_to_va(test_off),
            test_off,
            recoverable(data, test_off, gate_patched),
            gate_patched,
        )
    )
    sites.append(
        PatchSite(
            "spinner",
            "model.(*ConversationModel).renderPendingLight -> inject Halloween theme",
            fb_va,
            fb_off,
            recoverable(data, fb_off, fb_patched),
            fb_patched,
        )
    )

    # 49g. renderPendingLight band step 80ms -> 100ms
    step_stock = bytes.fromhex("ba28000000be") + struct.pack("<I", PENDING_LIGHT_STEP[0])
    step_patched = bytes.fromhex("ba28000000be") + struct.pack("<I", PENDING_LIGHT_STEP[1])
    step_hits = sorted(set(find_all(data, step_stock, rp) + find_all(data, step_patched, rp)))
    if len(step_hits) != 2:
        raise RuntimeError(f"renderPendingLight: expected 2 80ms step sites, found {len(step_hits)}")
    for idx, so in enumerate(step_hits):
        sites.append(
            PatchSite(
                "spinner",
                f"model.(*ConversationModel).renderPendingLight -> band step {PENDING_LIGHT_STEP[0]}ms -> {PENDING_LIGHT_STEP[1]}ms (#{idx + 1})",
                pe.off_to_va(so),
                so,
                step_stock,
                step_patched,
            )
        )

    # 49h. themerender.runningLightAt -> stage-color base (blue -> purple -> rose after 60s)
    la = funcs["themeRunningLightAt"]
    tr = funcs["themerenderRunningLight"]
    rgba_type_va, _ = _extract_rgba_types(data, pe, funcs)
    pv_m_hits = [
        struct.unpack_from("<I", data, o + 4)[0]
        for o in range(pv[0], pv[0] + 0x40)
        if data[o : o + 4] == b"\x48\x89\x84\x24"
    ]
    ms_hits = [
        struct.unpack_from("<I", data, o + 4)[0]
        for o in range(la[0], la[0] + 0x40)
        if data[o : o + 4] == b"\x48\x89\x8c\x24"
    ]
    if len(pv_m_hits) != 1 or len(ms_hits) != 1:
        raise RuntimeError("runningLightAt: could not locate pendingLineLayout m spill or ms spill")
    pv_m_slot, ms_slot = pv_m_hits[0], ms_hits[0]
    walk = (go_frame_size(data, la) + 0x10) + (go_frame_size(data, tr) + 0x10) + (go_frame_size(data, rp) + 0x10) + pv_m_slot
    _, _, start_field = _turn_start(data, pe, funcs["refreshActivityLabel"])

    light_va = pe.off_to_va(layout["light_detour"])
    dim_off: int | None = None
    dim_resume_span = 25
    dim_patch_len = 8
    dim_static_orig: bytes | None = None
    for off in range(la[0], la[1] - 25):
        if data[off : off + 4] == b"\x48\x8b\x8c\x24" and data[off + 8 : off + 17] == b"\x48\x85\xc9\x74\x04\x48\x8b\x49\x08":
            if data[off + 17 : off + 21] == b"\x48\x8b\xbc\x24":
                dim_off = off
                break
        if data[off] == 0xE9 and data[off + 5 : off + 8] == nops(3):
            if decode_rel32(data, off, pe.off_to_va(off), 0xE9) == light_va and data[off + 8 : off + 13] == b"\x48\x85\xc9\x74\x04":
                dim_off = off
                break
    if dim_off is None:
        # v1.5.28+: Go loads `DimFg` (`mov rcx, [rsp+0x130]; mov rdi, [rsp+0x138]`) directly before the Style
        # zero-loop and places `test rcx, rcx; je +4; mov rcx, [rcx+8]` (9B) immediately before `lea rax, [rsp+..];
        # mov ebx, 0x400; call Style.set`. Hook those 9 bytes directly to preserve the zero-loop and skip `mov [rcx+8]`.
        itab_check = b"\x48\x85\xc9\x74\x04\x48\x8b\x49\x08"
        direct_hits: list[int] = []
        for off in range(la[0], la[1] - 24):
            after = off + 9
            if data[after : after + 4] != b"\x48\x8d\x84\x24" or data[after + 8 : after + 13] != b"\xbb\x00\x04\x00\x00":
                continue
            if data[off : after] == itab_check:
                direct_hits.append(off)
            elif (
                data[off] == 0xE9
                and data[off + 5 : after] == nops(4)
                and decode_rel32(data, off, pe.off_to_va(off), 0xE9) == light_va
            ):
                direct_hits.append(off)
        if len(direct_hits) == 1:
            dim_off = direct_hits[0]
            dim_resume_span = 9
            dim_patch_len = 9
            dim_static_orig = itab_check
    if dim_off is None:
        raise RuntimeError("themerender.runningLightAt: could not locate DimFg palette load")
    dim_resume_va = pe.off_to_va(dim_off + dim_resume_span)
    light_code = assemble_x64(
        light_va,
        [
            b"\x4c\x8b\x9c\x24" + struct.pack("<I", walk),               # mov r11, [rsp + walk] (m)
            b"\x4d\x8b\x8b" + struct.pack("<I", start_field),            # mov r9, [r11 + start_field] (wall)
            b"\x4d\x85\xc9",                                             # test r9, r9
            ("jcc8", 0x4, ".l_zero"),                                    # je .l_zero
            ("jcc8", 0x9, ".l_nomono"),                                  # jns .l_nomono
            b"\x49\xd1\xe1\x49\xc1\xe9\x1f",                             # shl r9, 1; shr r9, 31
            b"\x48\xb8" + struct.pack("<Q", WALL_TO_UNIX_DELTA),         # movabs rax, WALL_TO_UNIX_DELTA
            b"\x49\x29\xc1",                                             # sub r9, rax
            ("jmp8", ".l_have_unix"),
            ".l_nomono",
            b"\x4d\x8b\x8b" + struct.pack("<I", start_field + 8),        # mov r9, [r11 + start_field + 8] (ext)
            b"\x48\xb8" + struct.pack("<Q", UNIX_TO_INT),                # movabs rax, UNIX_TO_INT
            b"\x49\x29\xc1",                                             # sub r9, rax
            ".l_have_unix",
            b"\x4c\x8b\x94\x24" + struct.pack("<I", ms_slot),            # mov r10, [rsp + ms_slot] (now_ms)
            b"\x4d\x69\xc9" + struct.pack("<I", 1000),                   # imul r9, r9, 1000
            b"\x4d\x29\xca",                                             # sub r10, r9 (elapsed_ms)
            b"\x49\x81\xfa" + struct.pack("<I", LONG_TURN * 1000),       # cmp r10, 60000
            ("jcc8", 0xC, ".l_zero"),                                    # jl .l_zero
            b"\x49\x81\xea" + struct.pack("<I", LONG_TURN * 1000),       # sub r10, 60000
            b"\x4c\x89\xd0\x31\xd2",                                     # mov rax, r10; xor edx, edx
            b"\xb9" + struct.pack("<I", STAGE_SECONDS * 1000),           # mov ecx, 12000
            b"\x48\xf7\xf1",                                             # div rcx
            b"\x48\x83\xf8" + bytes([TURN_STAGES - 1]),                  # cmp rax, 15
            ("jcc8", 0xE, ".l_stage_ok"),                                # jle .l_stage_ok
            b"\xb8" + struct.pack("<I", TURN_STAGES - 1),                # mov eax, 15
            ".l_stage_ok",
            b"\x49\x89\xc1",                                             # mov r9, rax
            ("jmp8", ".l_pick"),
            ".l_zero",
            b"\x45\x31\xc9",                                             # xor r9d, r9d
            ".l_pick",
            ("lea64", (0x48, 0x3D), at["rgba"]),                         # lea rdi, [rip -> rgba]
            b"\x4a\x8d\x3c\x8f",                                         # lea rdi, [rdi + r9*4]
            ("lea64", (0x48, 0x0D), rgba_type_va),                       # lea rcx, [rip -> rgba_type]
            ("jmp32", dim_resume_va),
        ],
    )
    if len(light_code) > LIGHT_LEAF_ROOM:
        raise RuntimeError(f"runningLightAt detour ({len(light_code)}B) exceeds {LIGHT_LEAF_ROOM}B")
    dim_patched = encode_jmp_rel32(pe.off_to_va(dim_off), light_va) + nops(dim_patch_len - 5)
    sites.append(
        PatchSite(
            "spinner",
            "themerender.runningLightAt -> stage-color base from turn start",
            pe.off_to_va(dim_off),
            dim_off,
            dim_static_orig if dim_static_orig is not None else recoverable(data, dim_off, dim_patched),
            dim_patched,
        )
    )
    sites.append(
        PatchSite(
            "spinner",
            "halloween.paint -> runningLightAt stage-color leaf",
            light_va,
            layout["light_detour"],
            recoverable(data, layout["light_detour"], light_code),
            light_code,
        )
    )

    # 49i. One space between the star and the word (`frame + " "` -> len 0)
    cat2_calls = find_calls_to(data, pe, pv, pe.off_to_va(funcs["concatstring2"][0]))
    sp_sites: list[int] = []
    for c in cat2_calls:
        for off, rex, modrm, tva in find_rip_leas(data, pe, (max(pv[0], c - 24), c)):
            toff = pe.try_va_to_off(tva)
            if toff is not None and data[toff] == 0x20 and data[off + 7 : off + 12] in (b"\xbe\x01\x00\x00\x00", b"\x31\xf6\x90\x90\x90"):
                sp_sites.append(off + 7)
    if len(sp_sites) != 1:
        raise RuntimeError(f"pendingLineLayout: expected 1 `frame + \" \"` site, found {len(sp_sites)}")
    sites.append(
        PatchSite(
            "spinner",
            'model.(*ConversationModel).pendingLineLayout -> single space after star frame',
            pe.off_to_va(sp_sites[0]),
            sp_sites[0],
            b"\xbe\x01\x00\x00\x00",
            b"\x31\xf6\x90\x90\x90",
        )
    )

    # 49j. populateLayout reserves the pending row twice (gap + line)
    pl = funcs["populateLayout"]
    pl_stock = bytes.fromhex("4885c90f94c10fb6c9")
    pl_patched = bytes.fromhex("4883f90119c983e102")
    pl_hits = find_all(data, pl_stock, pl) + find_all(data, pl_patched, pl)
    if len(pl_hits) != 1:
        raise RuntimeError(f"populateLayout: expected 1 pending-row reservation site, found {len(pl_hits)}")
    sites.append(
        PatchSite(
            "spinner",
            "model.(*ConversationModel).populateLayout -> reserve gap + line rows",
            pe.off_to_va(pl_hits[0]),
            pl_hits[0],
            pl_stock,
            pl_patched,
        )
    )

    # 49k. Tail decoration join + gap_leaf
    pd_calls = find_calls_to(data, pe, pv, pe.off_to_va(funcs["pendingDecoration"][0]))
    if len(pd_calls) != 1:
        raise RuntimeError(f"pendingLineLayout: expected 1 pendingDecoration call, found {len(pd_calls)}")
    pd_call = pd_calls[0]
    concat3_va = pe.off_to_va(funcs["concatstring3"][0])
    slots = _extract_pending_deco_slots(data, pe, pv, pd_call, concat3_va)
    join_off = slots["join_off"]
    tail_off = slots["tail_off"]
    tail_room = join_off - tail_off
    gap_leaf_off = layout["gap_leaf"]
    gap_leaf_va = pe.off_to_va(gap_leaf_off)
    c3_call_va = pe.off_to_va(slots["concat3_call_off"])

    tail_code = assemble_x64(
        pe.off_to_va(tail_off),
        [
            b"\x4c\x8b\x84\x24" + struct.pack("<I", slots["len_slot"]),       # mov r8, [rsp + len_slot]
            b"\x4d\x85\xc0",                                                 # test r8, r8
            ("jcc8", 0x5, pe.off_to_va(join_off)),                           # jne join
            b"\x31\xc0\x31\xdb\x31\xff",                                     # xor eax,eax; xor ebx,ebx; xor edi,edi
            (
                b"\x0f\xb6\x8c\x24" + struct.pack("<I", int(slots["ok_slot"]))
                if bool(slots.get("ok_disp32")) or int(slots["ok_slot"]) > 0xFF
                else b"\x0f\xb6\x4c\x24" + bytes([int(slots["ok_slot"])])
            ),                                                               # movzx ecx, byte ptr [rsp + ok_slot]
            b"\x80\xbc\x24" + struct.pack("<I", slots["is_pending_slot"]) + b"\x00",  # cmp byte ptr [rsp+is_pending], 0
            ("jmp8", pe.off_to_va(slots["after_deco_off"])),                 # jmp after_deco
        ],
    )
    if len(tail_code) > tail_room:
        raise RuntimeError(f"pendingLineLayout tail ({len(tail_code)}B) exceeds {tail_room}B")
    tail_patched = tail_code + nops(tail_room - len(tail_code))

    gap_code = assemble_x64(
        gap_leaf_va,
        [
            b"\x48\x85\xdb",                                                 # test rbx, rbx (deco.len)
            ("jcc8", 0x5, ".g_has_deco"),                                    # jne .g_has_deco
            b"\x31\xc9",                                                     # xor ecx, ecx
            ".g_has_deco",
            b"\x48\xff\xc1",                                                 # inc rcx (rows + 1)
            b"\x48\x89\x8c\x24" + struct.pack("<I", slots["rows_slot"]),     # mov [rsp + rows_slot], rcx
            b"\x4c\x8b\x84\x24" + struct.pack("<I", slots["ptr_slot"]),      # mov r8, [rsp + ptr_slot]
            b"\x4c\x8b\x8c\x24" + struct.pack("<I", slots["len_slot"]),      # mov r9, [rsp + len_slot]
            b"\x48\x89\xd9\x48\x89\xc3",                                     # mov rcx, rbx; mov rbx, rax
            ("lea64", (0x48, 0x3D), at[b"\n\n"]),                            # lea rdi, [rip -> "\n\n"]
            b"\xbe\x01\x00\x00\x00",                                         # mov esi, 1
            b"\x48\x85\xc9",                                                 # test rcx, rcx
            ("jcc8", 0x4, ".g_sep_ok"),                                      # je .g_sep_ok
            b"\x4d\x85\xc9",                                                 # test r9, r9
            ("jcc8", 0x4, ".g_sep_ok"),                                      # je .g_sep_ok
            b"\xbe\x02\x00\x00\x00",                                         # mov esi, 2
            ".g_sep_ok",
            b"\x31\xc0",                                                     # xor eax, eax
            ("jmp32", c3_call_va),                                           # jmp call concatstring3
        ],
    )
    if len(gap_code) > GAP_LEAF_ROOM:
        raise RuntimeError(f"gap_leaf ({len(gap_code)}B) exceeds {GAP_LEAF_ROOM}B")
    join_patched = encode_jmp_rel32(pe.off_to_va(join_off), gap_leaf_va) + nops(3)
    sites.extend(
        (
            PatchSite(
                "spinner",
                "halloween.paint -> pendingLineLayout gap leaf (blank row above pending line)",
                gap_leaf_va,
                gap_leaf_off,
                recoverable(data, gap_leaf_off, gap_code),
                gap_code,
            ),
            PatchSite(
                "spinner",
                "model.(*ConversationModel).pendingLineLayout -> join non-empty line via gap leaf",
                pe.off_to_va(tail_off),
                tail_off,
                recoverable(data, tail_off, tail_patched),
                tail_patched,
            ),
            PatchSite(
                "spinner",
                "model.(*ConversationModel).pendingLineLayout -> jump decoration join to gap leaf",
                pe.off_to_va(join_off),
                join_off,
                recoverable(data, join_off, join_patched),
                join_patched,
            ),
        )
    )

    # 49l. render.RunningLightWindow -> swing short text back and forth too
    rlw = funcs["runningLightWindow"]
    gate_rlw = [
        o for o in range(rlw[0], rlw[0] + 0x40)
        if data[o : o + 5] == b"\x48\x83\xf8\x19\x7d"
    ]
    if len(gate_rlw) != 1:
        raise RuntimeError(f"RunningLightWindow: expected 1 25-column test, found {len(gate_rlw)}")
    long_off = gate_rlw[0] + 6 + struct.unpack_from("<b", data, gate_rlw[0] + 5)[0]
    pp_hits = find_all(data, bytes.fromhex("488d540b054801d2"), (long_off, rlw[1]))
    if len(pp_hits) != 1:
        raise RuntimeError("RunningLightWindow: could not locate long-branch ping-pong fold")
    pp_va = pe.off_to_va(pp_hits[0])
    # Short branch right after `cmp rax, 0x19; jge` starts with optional nop + `test rcx, rcx; je ret0` (`48 85 c9 74 <rel8>`)
    test_rcx = data.find(b"\x48\x85\xc9\x74", gate_rlw[0] + 6, long_off)
    if test_rcx < 0:
        raise RuntimeError("RunningLightWindow: missing `test rcx, rcx; je` in short branch")
    ret0_off = test_rcx + 5 + struct.unpack_from("<b", data, test_rcx + 4)[0]
    short_div_off = test_rcx + 5
    short_room = ret0_off - short_div_off
    # Preserve `cmp rcx, -1` guard so `step == -1` never triggers `#DE` on `idiv`, then `mov rcx, r8` (textWidth) + `jmp pp_va`
    swing_code = assemble_x64(
        pe.off_to_va(short_div_off),
        [
            b"\x49\x89\xc0",                   # mov r8, rax (save textWidth)
            b"\x48\x89\xd8\x48\x89\xd3",       # mov rax, rbx; mov rbx, rdx
            b"\x48\x83\xf9\xff",               # cmp rcx, -1
            ("jcc8", 0x5, ".sw_neg1"),         # jne .sw_neg1
            b"\x48\xf7\xd8\x31\xd2",           # neg rax; xor edx, edx
            ("jmp8", ".sw_div_ok"),
            ".sw_neg1",
            b"\x48\x99\x48\xf7\xf9",           # cqo; idiv rcx
            ".sw_div_ok",
            b"\x4c\x89\xc1",                   # mov rcx, r8 (restore textWidth)
            ("jmp32", pp_va),                  # jmp long-branch ping-pong fold
        ],
    )
    if len(swing_code) > short_room:
        raise RuntimeError(f"RunningLightWindow short swing ({len(swing_code)}B) exceeds {short_room}B")
    swing_patched = swing_code + nops(short_room - len(swing_code))
    sites.append(
        PatchSite(
            "spinner",
            "render.RunningLightWindow -> short text swings back and forth too",
            pe.off_to_va(short_div_off),
            short_div_off,
            recoverable(data, short_div_off, swing_patched),
            swing_patched,
        )
    )
    return tuple(sites)


def _resolve_verb_sites(
    data: bytes | bytearray, pe: PEInfo, funcs: dict[str, tuple[int, int]]
) -> tuple[PatchSite, ...]:
    """Sites #56a-#56b: a verb per turn on the pending line for generating, thinking, and running."""
    ac = funcs["activityCandidate"]
    _, _, start_field = _turn_start(data, pe, funcs["refreshActivityLabel"])
    _, _, at, layout = _gemini_fill(pe, funcs)
    verb_off = layout["verb_leaf"]
    verb_va = pe.off_to_va(verb_off)

    # Locate `cmp rax, 4; je derive; cmp rax, 7` (`48 83 f8 04 74 <rel8> 48 83 f8 07`) or patched `e9 <rel32> 90 48 83 f8 07`
    o4 = None
    for off in range(ac[0], ac[1] - 12):
        if data[off : off + 5] == b"\x48\x83\xf8\x04\x74" and data[off + 6 : off + 10] == b"\x48\x83\xf8\x07":
            o4 = off
            break
        if data[off] == 0xE9 and data[off + 5 : off + 10] == b"\x90\x48\x83\xf8\x07":
            if decode_rel32(data, off, pe.off_to_va(off), 0xE9) == verb_va:
                o4 = off
                break
    if o4 is None:
        raise RuntimeError("activityCandidate: could not locate Running test before Compacting")

    m_spills = [
        data[o + 4]
        for o in range(ac[0], ac[0] + 0x20)
        if data[o : o + 4] == b"\x48\x89\x44\x24"
    ]
    if not m_spills:
        raise RuntimeError(f"activityCandidate: missing receiver spill [rsp+disp8]")
    m_spill = m_spills[0]

    label_entry_va = pe.off_to_va(o4 + 6)
    n = len(PENDING_VERBS)
    verb_code = assemble_x64(
        verb_va,
        [
            b"\x8d\x48\xfe",                                           # lea ecx, [rax - 2]
            b"\x83\xf9\x02",                                           # cmp ecx, 2
            ("jcc32", 0x7, label_entry_va),                            # ja label_entry (state not in 2..4)
            b"\x48\x8b\x4c\x24" + bytes([m_spill]),                    # mov rcx, [rsp + m_spill]
            b"\x48\x8b\x81" + struct.pack("<I", start_field),          # mov rax, [rcx + start_field] (wall)
            b"\x25\xff\xff\xff\x3f",                                   # and eax, 0x3fffffff (nanos)
            b"\x31\xd2\xb9" + struct.pack("<I", 1000) + b"\xf7\xf1",   # xor edx, edx; mov ecx, 1000; div ecx
            b"\x31\xd2\xb9" + struct.pack("<I", n) + b"\xf7\xf1",      # xor edx, edx; mov ecx, 24; div ecx
            b"\x48\xc1\xe2\x04",                                       # shl rdx, 4
            ("lea64", (0x48, 0x0D), at["verbs"]),                      # lea rcx, [rip -> verbs]
            b"\x0f\xb6\x1c\x11",                                       # movzx ebx, byte ptr [rcx + rdx]
            b"\x48\x8d\x44\x11\x01",                                   # lea rax, [rcx + rdx + 1]
            b"\xc9\xc3",                                               # leave; ret
        ],
    )
    if len(verb_code) > VERB_LEAF_ROOM:
        raise RuntimeError(f"verb_leaf ({len(verb_code)}B) exceeds {VERB_LEAF_ROOM}B")
    o4_patched = encode_jmp_rel32(pe.off_to_va(o4), verb_va) + NOP
    return (
        PatchSite(
            "pending-verbs",
            "model.(*ConversationModel).activityCandidate -> route generating/running states to verb leaf",
            pe.off_to_va(o4),
            o4,
            recoverable(data, o4, o4_patched),
            o4_patched,
        ),
        PatchSite(
            "pending-verbs",
            f"halloween.paint -> pick 1 of {n} verbs per turn from turnStart nanos",
            verb_va,
            verb_off,
            recoverable(data, verb_off, verb_code),
            verb_code,
        ),
    )


def _aside_tiers() -> list[tuple[bytes, int, int]]:
    """Progressive aside tier table `(format_bytes, base_cols, fallback_id)` in topological order (`fb < id`)."""
    fmt_for = lambda st: ELAPSED_FORMAT.replace(b")%", st.encode() + b")%")
    tiers: list[tuple[bytes, int, int]] = [
        (ELAPSED_EMPTY_FORMAT, 0, 0),
        (ELAPSED_FORMAT, 3, 0),
        (fmt_for(ELAPSED_STATES[4]), 3 + len(ELAPSED_STATES[4]), 1),
        (fmt_for(ELAPSED_STATES[3]), 3 + len(ELAPSED_STATES[3]), 1),
    ]
    for _, shown in EFFORT_WORDS:
        st = ELAPSED_STATES[3] + EFFORT_PHRASE.format(shown)
        tiers.append((fmt_for(st), 3 + len(st), 3))
    tiers.append((fmt_for(ELAPSED_LONG_THOUGHT), 3 + len(ELAPSED_LONG_THOUGHT), 3))
    for _, shown in EFFORT_WORDS:
        st = ELAPSED_STATES[3] + EFFORT_PHRASE.format(shown)
        tiers.append((fmt_for(st), 3 + len(st), 9))
    for i, (_, shown) in enumerate(EFFORT_WORDS):
        st = ELAPSED_LONG_THOUGHT + EFFORT_PHRASE.format(shown)
        tiers.append((fmt_for(st), 3 + len(st), 10 + i))
    return tiers


def _model_label_path(data: bytes | bytearray, pe: PEInfo, funcs: dict[str, tuple[int, int]]) -> dict[str, int]:
    """Extract `ConversationModel -> Manager -> Store -> Config -> label` field offsets."""
    mv = funcs["messageListViewportHeight"]
    mgr_hits = [
        data[o + 3]
        for o in range(mv[0], mv[0] + 0x38)
        if data[o : o + 3] == b"\x48\x8b\x48"
    ]
    ms = funcs["managerStore"]
    st_hits = [
        data[o + 3]
        for o in range(ms[0], ms[1] - 4)
        if data[o : o + 3] == b"\x48\x8b\x41"
    ]
    cl = funcs["currentModelLabel"]
    cfg_hits: list[tuple[int, int]] = []
    for o in range(cl[0], cl[1] - 15):
        if data[o : o + 3] == b"\x48\x8b\x88" and data[o + 7 : o + 12] == b"\x48\x85\xc9\x74\x19":
            cfg = struct.unpack_from("<I", data, o + 3)[0]
            # Followed by `mov rbx, [rcx+disp8]; test rbx, rbx; je +6; mov rax, [rcx+label_off]`
            if data[o + 12 : o + 15] == b"\x48\x8b\x59" and data[o + 21 : o + 24] == b"\x48\x8b\x41":
                cfg_hits.append((cfg, data[o + 24]))
    if len(mgr_hits) != 1 or len(st_hits) != 1 or len(cfg_hits) != 1:
        raise RuntimeError(f"model_label_path: unexpected offsets mv={mgr_hits} st={st_hits} cfg={cfg_hits}")
    return {"manager": mgr_hits[0], "store": st_hits[0], "config": cfg_hits[0][0], "label": cfg_hits[0][1]}


def _build_elapsed_payload(
    data: bytes | bytearray,
    pe: PEInfo,
    funcs: dict[str, tuple[int, int]],
    layout: dict[str, int],
    slots: dict[str, int],
) -> tuple[bytes, bytes, int, int]:
    """Assemble `elapsed_data` (effort matchers + tier records + formats) and `elapsed_code` (`width_entry`, `fmt_entry`, `select_aside`)."""
    tiers = _aside_tiers()
    label = _model_label_path(data, pe, funcs)
    _, _, start_field = _turn_start(data, pe, funcs["refreshActivityLabel"])
    kind_off = start_field - 0x10

    data_off = layout["elapsed_data"]
    data_va = pe.off_to_va(data_off)
    match_va = data_va
    table_va = match_va + 16 * (len(EFFORT_WORDS) + 1)
    fmts_va = table_va + 8 * len(tiers)

    fmt_pos: dict[bytes, int] = {}
    unique_fmts: list[bytes] = []
    pos = fmts_va
    for fmt_bytes, _, _ in tiers:
        if fmt_bytes not in fmt_pos:
            fmt_pos[fmt_bytes] = pos
            unique_fmts.append(fmt_bytes)
            pos += len(fmt_bytes)

    matches = b""
    for suffix, _ in EFFORT_WORDS:
        raw = suffix.encode()
        mask = ((1 << 64) - 1) ^ ((1 << (8 * (8 - len(raw)))) - 1)
        matches += struct.pack("<QQ", int.from_bytes(raw.rjust(8, b"\x00"), "little") & mask, mask)
    matches += bytes(16)
    records = b"".join(
        struct.pack("<IHBB", fmt_pos[fmt_bytes] - table_va, len(fmt_bytes), base_cols, fb)
        for fmt_bytes, base_cols, fb in tiers
    )
    data_blob = (matches + records + b"".join(unique_fmts))
    data_blob = data_blob.ljust((len(data_blob) + 3) & ~0x3, b"\x00")
    if len(data_blob) > ELAPSED_DATA_BUDGET:
        raise RuntimeError(f"elapsedSuffix data ({len(data_blob)}B) exceeds {ELAPSED_DATA_BUDGET}B")

    code_off = layout["elapsed_code"]
    code_va = pe.off_to_va(code_off)
    # Note: width_entry / fmt_entry are entered via `jmp`, NOT `call`, so RSP matches compactingLabel's frame.
    # No `call` or `ret` instructions appear inside `halloween.paint` so Go stack unwinding stays consistent.
    ops: list = [
        ".width_entry",
        b"\x48\x8b\x44\x24" + bytes([slots["m_slot"]]),       # mov rax, [rsp + m_slot]
        b"\x48\x8b\x5c\x24" + bytes([slots["secs_slot"]]),    # mov rbx, [rsp + secs_slot]
        b"\x48\x8b\x4c\x24" + bytes([slots["pad_slot"]]),     # mov rcx, [rsp + pad_slot]
        b"\x48\x8b\x7c\x24" + bytes([slots["dur_len_slot"]]), # mov rdi, [rsp + dur_len_slot]
        ("lea64", (0x4C, 0x1D), ".width_ret"),                # lea r11, [rip -> .width_ret]
        ("jmp8", ".select_aside"),
        ".width_ret",
        b"\x4c\x89\xd0",                                      # mov rax, r10 (rem = pad - used for convT64)
        ("jmp32", pe.off_to_va(slots["conv1_call"])),

        ".fmt_entry",
        b"\x48\x8b\x44\x24" + bytes([slots["m_slot"]]),       # mov rax, [rsp + m_slot]
        b"\x48\x8b\x5c\x24" + bytes([slots["secs_slot"]]),    # mov rbx, [rsp + secs_slot]
        b"\x48\x8b\x4c\x24" + bytes([slots["pad_slot"]]),     # mov rcx, [rsp + pad_slot]
        b"\x48\x8b\x7c\x24" + bytes([slots["dur_len_slot"]]), # mov rdi, [rsp + dur_len_slot]
        ("lea64", (0x4C, 0x1D), ".fmt_ret"),                  # lea r11, [rip -> .fmt_ret]
        ("jmp8", ".select_aside"),
        ".fmt_ret",
        b"\x4c\x89\xc0",                                      # mov rax, r8 (fmt.ptr)
        b"\x4c\x89\xcb",                                      # mov rbx, r9 (fmt.len)
        ("jmp32", pe.off_to_va(slots["fmt_resume"])),

        # select_aside(rax=m, rbx=secs, rcx=pad, rdi=dur_len, r11=ret_va) -> r8=fmt_ptr, r9=fmt_len, r10=rem
        # Uses only Go volatile registers and never touches r11 after entry.
        ".select_aside",
        b"\x4c\x8b\x90" + struct.pack("<I", kind_off),        # mov r10, [rax + kind_off]
        b"\xbe\x01\x00\x00\x00",                              # mov esi, 1
        b"\x49\x83\xfa\x04",                                  # cmp r10, 4 (Running)
        b"\xba\x02\x00\x00\x00",                              # mov edx, 2
        b"\x48\x0f\x44\xf2",                                  # cmove rsi, rdx
        b"\x49\x83\xfa\x03",                                  # cmp r10, 3 (Thinking)
        ("jcc32", 0x5, ".sa_loop_setup"),                     # jne .sa_loop_setup

        # Inlined effort matcher: r10 = 0..5 (0 = none, 1..5 = Low..Max), preserves rbx, rcx, rdi, r11
        b"\x45\x31\xd2",                                      # xor r10d, r10d
        b"\x48\x8b\x50" + bytes([label["manager"]]),          # mov rdx, [rax + manager]
        b"\x48\x85\xd2",                                      # test rdx, rdx
        ("jcc8", 0x4, ".ef_done"),                            # je .ef_done
        b"\x48\x8b\x52" + bytes([label["store"]]),            # mov rdx, [rdx + store]
        b"\x48\x85\xd2",                                      # test rdx, rdx
        ("jcc8", 0x4, ".ef_done"),                            # je .ef_done
        b"\x48\x8b\x92" + struct.pack("<I", label["config"]), # mov rdx, [rdx + config]
        b"\x48\x85\xd2",                                      # test rdx, rdx
        ("jcc8", 0x4, ".ef_done"),                            # je .ef_done
        b"\x4c\x8b\x42" + bytes([label["label"]]),            # mov r8, [rdx + label.ptr]
        b"\x4c\x8b\x4a" + bytes([label["label"] + 8]),        # mov r9, [rdx + label.len]
        b"\x49\x83\xf9\x08",                                  # cmp r9, 8
        ("jcc8", 0xC, ".ef_done"),                            # jl .ef_done
        b"\x4d\x01\xc8",                                      # add r8, r9
        b"\x4d\x8b\x40\xf8",                                  # mov r8, [r8 - 8] (last 8 bytes of model label)
        ("lea64", (0x4C, 0x0D), match_va),                    # lea r9, [rip -> match_va]
        b"\xba\x01\x00\x00\x00",                              # mov edx, 1
        ".ef_loop",
        b"\x49\x8b\x31",                                      # mov rsi, [r9] (expected)
        b"\x48\x85\xf6",                                      # test rsi, rsi
        ("jcc8", 0x4, ".ef_done"),                            # je .ef_done
        b"\x49\x8b\x41\x08",                                  # mov rax, [r9 + 8] (mask)
        b"\x4c\x21\xc0",                                      # and rax, r8
        b"\x48\x39\xf0",                                      # cmp rax, rsi
        ("jcc8", 0x4, ".ef_found"),                           # je .ef_found
        b"\x49\x83\xc1\x10",                                  # add r9, 16
        b"\x48\xff\xc2",                                      # inc rdx
        ("jmp8", ".ef_loop"),
        ".ef_found",
        b"\x49\x89\xd2",                                      # mov r10, rdx (1..5)
        ".ef_done",

        b"\x48\x83\xfb" + bytes([LONG_TURN]),                 # cmp rbx, 60
        ("jcc8", 0xD, ".sa_long"),                            # jge .sa_long
        b"\xbe\x03\x00\x00\x00",                              # mov esi, 3
        b"\x4d\x85\xd2",                                      # test r10, r10
        ("jcc8", 0x4, ".sa_loop_setup"),                      # je .sa_loop_setup
        b"\x49\x8d\x72\x03",                                  # lea rsi, [r10 + 3] (4..8)
        ("jmp8", ".sa_loop_setup"),
        ".sa_long",
        b"\xbe\x09\x00\x00\x00",                              # mov esi, 9 (deep in thought)
        b"\x4d\x85\xd2",                                      # test r10, r10
        ("jcc8", 0x4, ".sa_loop_setup"),                      # je .sa_loop_setup
        b"\x49\x8d\x72\x0e",                                  # lea rsi, [r10 + 14] (15..19)

        ".sa_loop_setup",
        ("lea64", (0x4C, 0x05), table_va),                    # lea r8, [rip -> table_va]
        ".sa_loop",
        b"\x49\x8b\x14\xf0",                                  # mov rdx, [r8 + rsi*8] (record = 8B)
        b"\x48\x85\xf6",                                      # test rsi, rsi
        ("jcc8", 0x4, ".sa_empty"),                           # je .sa_empty
        b"\x48\x89\xd0\x48\xc1\xe8\x30\x0f\xb6\xc0",          # mov rax, rdx; shr rax, 48; movzx eax, al (base_cols)
        b"\x48\x01\xf8",                                      # add rax, rdi (needed = base_cols + dur_len)
        b"\x49\x89\xca",                                      # mov r10, rcx (pad)
        b"\x49\x29\xc2",                                      # sub r10, rax (rem = pad - needed)
        ("jcc8", 0xF, ".sa_hit"),                             # jg .sa_hit (rem > 0)
        b"\x48\x89\xd6\x48\xc1\xee\x38",                      # mov rsi, rdx; shr rsi, 56 (fallback id)
        ("jmp8", ".sa_loop"),

        ".sa_empty",
        b"\x49\x89\xca",                                      # mov r10, rcx (rem = pad; keep r8 = table_va!)
        ".sa_hit",
        b"\x89\xd0",                                          # mov eax, edx (fmt_rel_off, 32-bit)
        b"\x49\x01\xc0",                                      # add r8, rax (r8 = fmt_ptr)
        b"\x49\x89\xd1\x49\xc1\xe9\x20\x45\x0f\xb7\xc9",      # mov r9, rdx; shr r9, 32; movzx r9d, r9w (r9 = fmt_len)
        b"\x41\xff\xe3",                                      # jmp r11
    ]

    lbl_offs: dict[str, int] = {}
    cur = 0
    for item in ops:
        if isinstance(item, str):
            lbl_offs[item] = cur
        elif isinstance(item, (bytes, bytearray)):
            cur += len(item)
        elif item[0] in ("jmp8", "jcc8"):
            cur += 2
        elif item[0] in ("jmp32", "call32"):
            cur += 5
        elif item[0] == "jcc32":
            cur += 6
        elif item[0] == "lea64":
            cur += 7
    code_bytes = assemble_x64(code_va, ops)
    if len(code_bytes) > ELAPSED_CODE_ROOM:
        raise RuntimeError(f"elapsed_code ({len(code_bytes)}B) exceeds {ELAPSED_CODE_ROOM}B")
    return data_blob, code_bytes, code_va + lbl_offs[".width_entry"], code_va + lbl_offs[".fmt_entry"]


def _resolve_elapsed_sites(
    data: bytes | bytearray, pe: PEInfo, funcs: dict[str, tuple[int, int]]
) -> tuple[PatchSite, ...]:
    """Sites #50a-#50j: single ellipsis, turn-wide timer, progressive elapsed aside, and phase-timer suppression."""
    sites: list[PatchSite] = []
    pv = funcs["pendingLineLayout"]
    _, _, at, layout = _gemini_fill(pe, funcs)
    ell_va = at[ELLIPSIS.encode()]

    # 50a. `...` -> `…` in pendingLineLayout (+ fitPendingLabel)
    def find_dots(bounds: tuple[int, int]) -> list[int]:
        out: list[int] = []
        for off, rex, modrm, tva in find_rip_leas(data, pe, bounds):
            if rex == 0x48 and modrm == 0x3D and data[off + 7 : off + 12] == b"\xbe\x03\x00\x00\x00":
                if tva == ell_va:
                    out.append(off)
                else:
                    toff = pe.try_va_to_off(tva)
                    if toff is not None and data[toff : toff + 3] == b"...":
                        out.append(off)
        return out

    pv_dots = find_dots(pv)
    if len(pv_dots) not in (1, 2):
        raise RuntimeError(f"pendingLineLayout: expected 1 or 2 `...` LEAs, found {len(pv_dots)}")
    pv_dot_p = encode_rip_lea(pe.off_to_va(pv_dots[0]), ell_va, 0x48, 0x3D)
    sites.append(
        PatchSite(
            "pending-line",
            "model.(*ConversationModel).pendingLineLayout -> `…` after the text, not `...`",
            pe.off_to_va(pv_dots[0]),
            pv_dots[0],
            recoverable(data, pv_dots[0], pv_dot_p),
            pv_dot_p,
        )
    )
    if "fitPendingLabel" in funcs:
        fpl = funcs["fitPendingLabel"]
        fpl_dots = find_dots(fpl)
        if not fpl_dots:
            raise RuntimeError("fitPendingLabel: expected `...` LEA")
        fpl_dot_p = encode_rip_lea(pe.off_to_va(fpl_dots[0]), ell_va, 0x48, 0x3D)
        sites.append(
            PatchSite(
                "pending-line",
                "model.fitPendingLabel -> `…` after the text, not `...`",
                pe.off_to_va(fpl_dots[0]),
                fpl_dots[0],
                recoverable(data, fpl_dots[0], fpl_dot_p),
                fpl_dot_p,
            )
        )

    # 50j. Suppress upstream per-phase `activityPhaseTimer` shimmer suffix
    if "activityPhaseTimerElapsed" in funcs:
        el_calls = find_calls_to(data, pe, pv, pe.off_to_va(funcs["activityPhaseTimerElapsed"][0]))
        if len(el_calls) != 1:
            raise RuntimeError(f"pendingLineLayout: expected 1 activityPhaseTimer.elapsed call, found {len(el_calls)}")
        skips: list[tuple[int, bytes]] = []
        for o in range(max(pv[0], el_calls[0] - 0x60), el_calls[0] - 8):
            if data[o : o + 3] != b"\x40\x84\xf6":
                continue
            if data[o + 3] == 0x74 and 6 <= data[o + 4] <= 0x18:
                target = o + 5 + data[o + 4]
                if target < el_calls[0] and data[target : target + 4] == b"\x48\x83\xff\x03":
                    skips.append((o + 3, bytes(data[o + 3 : o + 5])))
            elif data[o + 3 : o + 5] == b"\x90\x90":
                cmp_idx = data.find(b"\x48\x83\xff\x03", o + 5 + 6, min(el_calls[0], o + 5 + 0x19))
                if cmp_idx != -1:
                    skips.append((o + 3, bytes([0x74, cmp_idx - (o + 5)])))
        if len(skips) != 1:
            raise RuntimeError(f"pendingLineLayout: expected 1 activityPhaseTimer gate, found {len(skips)}")
        skip_off, skip_orig = skips[0]
        sites.append(
            PatchSite(
                "pending-line",
                "model.(*ConversationModel).pendingLineLayout -> suppress upstream phase timer (keep turn-wide aside)",
                pe.off_to_va(skip_off),
                skip_off,
                skip_orig,
                b"\x90\x90",
            )
        )

    # 50b. refreshActivityLabel: stamp turnStart for every busy state
    rf = funcs["refreshActivityLabel"]
    cmp_off, _, start_field = _turn_start(data, pe, rf)
    sites.append(
        PatchSite(
            "pending-line",
            "model.(*ConversationModel).refreshActivityLabel -> stamp turnStart for every busy state",
            pe.off_to_va(cmp_off + 3),
            cmp_off + 3,
            b"\x07\x74",
            b"\x00\x75",
        )
    )

    # 50c. activityCandidate: Compacting takes plain label (`cmp rax, 7; je +9` -> NOP)
    ac = funcs["activityCandidate"]
    ac7 = [
        o for o in range(ac[0], ac[1] - 8)
        if data[o : o + 4] == b"\x48\x83\xf8\x07" and data[o + 4 : o + 6] in (b"\x74\x09", b"\x90\x90")
    ]
    if len(ac7) != 1:
        raise RuntimeError(f"activityCandidate: expected 1 Compacting test, found {len(ac7)}")
    sites.append(
        PatchSite(
            "pending-line",
            "model.(*ConversationModel).activityCandidate -> Compacting shows its plain label",
            pe.off_to_va(ac7[0] + 4),
            ac7[0] + 4,
            b"\x74\x09",
            b"\x90\x90",
        )
    )

    # 50e-50g. pendingLineLayout: always run right-hand layout, reserve budgets, call compactingLabel (elapsedSuffix)
    m_hits = [
        struct.unpack_from("<I", data, o + 4)[0]
        for o in range(pv[0], pv[0] + 0x40)
        if data[o : o + 4] == b"\x48\x89\x84\x24"
    ]
    if len(m_hits) != 1:
        raise RuntimeError("pendingLineLayout: missing receiver spill")
    m_slot = m_hits[0]

    # Budget 1: `lea r8, [rsi - 3]` (`4c 8d 46 fd` -> `4c 8d 46 dc`, STATUS_RESERVE=36)
    b1_stock = bytes([0x4C, 0x8D, 0x46, (-3) & 0xFF])
    b1_patched = bytes([0x4C, 0x8D, 0x46, (-STATUS_RESERVE) & 0xFF])
    b1_hits = find_all(data, b1_stock, pv) + find_all(data, b1_patched, pv)
    # Budget 2: `add rcx, -3` (`48 83 c1 fd` -> `48 83 c1 f6`, LABEL_RESERVE=10)
    b2_stock = bytes([0x48, 0x83, 0xC1, (-3) & 0xFF])
    b2_patched = bytes([0x48, 0x83, 0xC1, (-LABEL_RESERVE) & 0xFF])
    b2_hits = find_all(data, b2_stock, pv) + find_all(data, b2_patched, pv)
    if len(b1_hits) != 1 or len(b2_hits) != 1:
        raise RuntimeError(f"pendingLineLayout: expected 1 each truncation reserve, found b1={len(b1_hits)} b2={len(b2_hits)}")
    trunc_reserve = b2_hits[0]

    # Right-hand status test before `trunc_reserve`: `test rbx, rbx; je <rel32>` (`48 85 db 0f 84 <rel32>`)
    gate_hits = [
        o + 3
        for o in range(max(pv[0], trunc_reserve - 0x60), trunc_reserve - 6)
        if data[o : o + 3] == b"\x48\x85\xdb" and (data[o + 3 : o + 5] == b"\x0f\x84" or data[o + 3 : o + 9] == nops(6))
    ]
    if len(gate_hits) != 1:
        raise RuntimeError(f"pendingLineLayout: expected 1 right-hand status test before trunc_reserve, found {len(gate_hits)}")

    cl = funcs["compactingLabel"]
    cl_va = pe.off_to_va(cl[0])
    sr_va = pe.off_to_va(funcs["stringsRepeat"][0])
    rep_calls = [
        c for c in find_calls_to(data, pe, pv, sr_va) + find_calls_to(data, pe, pv, cl_va)
        if c > trunc_reserve
    ]
    if len(rep_calls) != 1:
        raise RuntimeError(f"pendingLineLayout: expected 1 padding strings.Repeat after trunc_reserve, found {len(rep_calls)}")
    rp_call = rep_calls[0]
    # Look backward ~36B for `test rdx, rdx` (`48 85 d2`), `mov [rsp+pad_slot], rdx` (`48 89 94 24 <u32>`)
    trdx = data.rfind(b"\x48\x85\xd2", rp_call - 40, rp_call)
    pad_spill = data.rfind(b"\x48\x89\x94\x24", rp_call - 40, rp_call)
    if trdx < 0 or pad_spill < 0:
        raise RuntimeError("pendingLineLayout: unexpected padding setup before strings.Repeat")
    pad_slot_pv = struct.unpack_from("<I", data, pad_spill + 4)[0]
    prep_off = trdx - 2 if data[trdx - 2 : trdx] == b"\x31\xc9" else trdx
    prep_room = rp_call - prep_off
    # Assemble: `xor ecx, ecx; test rdx, rdx; cmovl rdx, rcx; mov [rsp+pad_slot_pv], rdx; mov rax, [rsp+m_slot]; mov rbx, rdx; xor r8d, r8d; nop*; call compactingLabel`
    prep_core = (
        b"\x31\xc9\x48\x85\xd2\x48\x0f\x4c\xd1"
        + b"\x48\x89\x94\x24" + struct.pack("<I", pad_slot_pv)
        + b"\x48\x8b\x84\x24" + struct.pack("<I", m_slot)
        + b"\x48\x89\xd3\x45\x31\xc0"
    )
    if len(prep_core) > prep_room:
        raise RuntimeError(f"pendingLineLayout: padding prep ({len(prep_core)}B) exceeds {prep_room}B")
    prep_patched = prep_core + nops(prep_room - len(prep_core)) + encode_call_rel32(pe.off_to_va(rp_call), cl_va)

    sites.extend(
        (
            PatchSite(
                "pending-line",
                "model.(*ConversationModel).pendingLineLayout -> lay out text, suffix, status even with no status",
                pe.off_to_va(gate_hits[0]),
                gate_hits[0],
                None if data[gate_hits[0] : gate_hits[0] + 6] == nops(6) else bytes(data[gate_hits[0] : gate_hits[0] + 6]),
                nops(6),
            ),
            PatchSite(
                "pending-line",
                f"model.(*ConversationModel).pendingLineLayout -> statusSlot.fitWithScroll reserves {STATUS_RESERVE} cols",
                pe.off_to_va(b1_hits[0]),
                b1_hits[0],
                b1_stock,
                b1_patched,
            ),
            PatchSite(
                "pending-line",
                f"model.(*ConversationModel).pendingLineLayout -> text reserves {LABEL_RESERVE} cols for bare timer",
                pe.off_to_va(b2_hits[0]),
                b2_hits[0],
                b2_stock,
                b2_patched,
            ),
            PatchSite(
                "pending-line",
                "model.(*ConversationModel).pendingLineLayout -> padding comes from elapsedSuffix(m, pad)",
                pe.off_to_va(prep_off),
                prep_off,
                recoverable(data, prep_off, prep_patched),
                prep_patched,
            ),
        )
    )

    # 50d + 50i. Rebuild `compactingLabel` -> `elapsedSuffix(m, pad)`
    sub_calls = find_calls_to(data, pe, cl, pe.off_to_va(funcs["timeSub"][0])) + find_calls_to(
        data, pe, cl, pe.off_to_va(funcs["timeSince"][0])
    )
    fd_calls = find_calls_to(data, pe, cl, pe.off_to_va(funcs["fmtDuration"][0]))
    ag_calls = find_calls_to(data, pe, cl, pe.off_to_va(funcs["agentStateLabel"][0]))
    if len(sub_calls) != 1 or len(fd_calls) != 1:
        raise RuntimeError(f"compactingLabel: unexpected call layout sub={len(sub_calls)} fd={len(fd_calls)}")
    sub_off, fd_off = sub_calls[0], fd_calls[0]
    ag2_hits = [c for c in ag_calls if c > sub_off]

    # Locate prologue spills `mov [rsp+rcx_spill], rcx` (`48 89 8c 24 <u32>`) and `mov [rsp+r8_spill], r8` (`4c 89 84 24 <u32>`)
    rcx_sp_idx = data.find(b"\x48\x89\x8c\x24", cl[0], cl[0] + 0x30)
    r8_sp_idx = data.find(b"\x4c\x89\x84\x24", cl[0], cl[0] + 0x30)
    if rcx_sp_idx < 0 or r8_sp_idx < 0:
        raise RuntimeError("compactingLabel: missing prologue rcx/r8 spills")
    rcx_spill = struct.unpack_from("<I", data, rcx_sp_idx + 4)[0]
    r8_spill = struct.unpack_from("<I", data, r8_sp_idx + 4)[0]
    head_start = r8_sp_idx + 8

    if len(ag2_hits) == 1:
        ag2_off = ag2_hits[0]
        secs_idx = data.rfind(b"\x48\x89\x54\x24", sub_off, ag2_off)
        if secs_idx < 0 or data[ag2_off - 7 : ag2_off] != b"\xb8\x07\x00\x00\x00\x31\xdb":
            raise RuntimeError("compactingLabel: unexpected secs store or AgentState.Label setup")
        secs_store_off = secs_idx
        secs_slot = data[secs_idx + 4]
        lab_nop_start = ag2_off - 7
        if data[ag2_off + 5 : ag2_off + 9] != b"\x48\x89\x44\x24" or data[ag2_off + 10 : ag2_off + 14] != b"\x48\x89\x5c\x24":
            raise RuntimeError("compactingLabel: unexpected AgentState.Label result spills")
        m_slot_cl = data[ag2_off + 9]
        pad_slot_cl = data[ag2_off + 14]
        lab_nop_end = ag2_off + 15
    elif not ag2_hits and data[head_start : head_start + 4] == b"\x48\x89\x44\x24" and data[head_start + 5 : head_start + 9] == b"\x48\x89\x5c\x24":
        m_slot_cl = data[head_start + 4]
        pad_slot_cl = data[head_start + 9]
        secs_idx = data.rfind(b"\x48\x89\x54\x24", sub_off, fd_off)
        if secs_idx < 0 or data[secs_idx + 5 : secs_idx + 27] != nops(22):
            raise RuntimeError("compactingLabel: unexpected patched secs store / NOP block")
        secs_store_off = secs_idx
        secs_slot = data[secs_idx + 4]
        lab_nop_start = secs_idx + 5
        lab_nop_end = secs_idx + 27
    else:
        raise RuntimeError(f"compactingLabel: unexpected AgentState.Label layout ag2={len(ag2_hits)}")

    # Locate `dur_len_slot` after `fd_off`
    if data[fd_off + 5 : fd_off + 9] != b"\x48\x89\x44\x24" or data[fd_off + 10 : fd_off + 14] != b"\x48\x89\x5c\x24":
        raise RuntimeError("compactingLabel: unexpected fmtDuration result spills")
    dur_len_slot = data[fd_off + 14]

    # Locate `conv1` (first convTstring or convT64 after `fd_off`) & `fmt_load` (`lea rax, [rip+...]; mov ebx, ...` before `lea rcx, [rsp+...]`)
    conv_after = [
        c for c in (
            find_calls_to(data, pe, cl, pe.off_to_va(funcs["convTstring"][0]))
            + find_calls_to(data, pe, cl, pe.off_to_va(funcs["convT64"][0]))
        )
        if c > fd_off
    ]
    if not conv_after:
        raise RuntimeError("compactingLabel: missing convT call after fmtDuration")
    conv1_call = min(conv_after)
    conv1_prep = conv1_call - 10  # `mov rax, [rsp+m_slot_cl]; mov rbx, [rsp+pad_slot_cl]` (10B)

    # Locate `int_type_va` from `fmtDuration` (`call convT64` followed by `lea rcx, [rip -> int_type]`)
    fd_bounds = funcs["fmtDuration"]
    fd_convs = find_calls_to(data, pe, fd_bounds, pe.off_to_va(funcs["convT64"][0]))
    int_types = {
        pe.off_to_va(c + 12) + struct.unpack_from("<i", data, c + 8)[0]
        for c in fd_convs
        if data[c + 5 : c + 8] == b"\x48\x8d\x0d"
    }
    if len(int_types) != 1:
        raise RuntimeError(f"fmtDuration: expected 1 boxed int type, found {len(int_types)}")
    int_type_va = int_types.pop()

    # Locate `lea rdx, [rip -> type]` (`48 8d 15 <disp32>`) right after `conv1_call`
    if data[conv1_call + 5 : conv1_call + 8] != b"\x48\x8d\x15":
        raise RuntimeError("compactingLabel: expected `lea rdx, [rip+disp]` after conv1")
    conv1_type_off = conv1_call + 5

    # Locate `fmt_load` (`lea rax, [rip+...]; mov ebx, imm32` or already-patched `e9 <rel32> 90*7`) right before `lea rcx, [rsp+...]; mov edi, 2`
    sp_lea_hits = [
        o for o in range(conv1_call + 12, cl[1] - 12)
        if data[o : o + 4] == b"\x48\x8d\x4c\x24" and data[o + 5 : o + 10] == b"\xbf\x02\x00\x00\x00"
    ]
    if len(sp_lea_hits) != 1:
        raise RuntimeError("compactingLabel: could not locate fmt.Sprintf 2-arg call setup")
    fmt_resume = sp_lea_hits[0]
    fmt_load = fmt_resume - 12

    data_blob, code_bytes, width_entry_va, fmt_entry_va = _build_elapsed_payload(
        data,
        pe,
        funcs,
        layout,
        {
            "m_slot": m_slot_cl,
            "secs_slot": secs_slot,
            "pad_slot": pad_slot_cl,
            "dur_len_slot": dur_len_slot,
            "conv1_call": conv1_call,
            "fmt_resume": fmt_resume,
        },
    )

    # Assemble patched `compactingLabel` body `[head_start : fmt_resume]`
    body_orig = bytes(data[head_start:fmt_resume])
    body = bytearray(body_orig)

    def put(off: int, patch: bytes) -> None:
        rel = off - head_start
        body[rel : rel + len(patch)] = patch

    head_code = assemble_x64(
        pe.off_to_va(head_start),
        [
            b"\x48\x89\x44\x24" + bytes([m_slot_cl]),                     # mov [rsp + m_slot_cl], rax (save m!)
            b"\x48\x89\x5c\x24" + bytes([pad_slot_cl]),                   # mov [rsp + pad_slot_cl], rbx (save pad!)
            b"\x48\xc7\x84\x24" + struct.pack("<II", r8_spill, 0),        # mov qword ptr [rsp + r8_spill], 0
            b"\x48\x8b\x88" + struct.pack("<I", start_field + 0x10),      # mov rcx, [rax + start_field + 0x10] (loc)
            b"\x48\x8b\x98" + struct.pack("<I", start_field + 0x08),      # mov rbx, [rax + start_field + 0x08] (ext)
            b"\x48\x8b\x80" + struct.pack("<I", start_field),             # mov rax, [rax + start_field] (wall)
            b"\x48\x89\x8c\x24" + struct.pack("<I", rcx_spill),           # mov [rsp + rcx_spill], rcx
            b"\x48\x85\xc0",                                              # test rax, rax
            ("jcc8", 0x5, pe.off_to_va(sub_off)),                         # jne sub_off (time.Since)
            b"\x48\x85\xdb",                                              # test rbx, rbx
            ("jcc8", 0x5, pe.off_to_va(sub_off)),                         # jne sub_off
            b"\x31\xd2",                                                  # xor edx, edx
            ("jmp32", pe.off_to_va(secs_store_off)),                      # jmp secs_store
        ],
    )
    head_room = sub_off - head_start
    if len(head_code) > head_room:
        raise RuntimeError(f"compactingLabel head ({len(head_code)}B) exceeds {head_room}B")
    put(head_start, head_code + nops(head_room - len(head_code)))
    put(sub_off, encode_call_rel32(pe.off_to_va(sub_off), pe.off_to_va(funcs["timeSince"][0])))
    put(lab_nop_start, nops(lab_nop_end - lab_nop_start))
    put(conv1_prep, encode_jmp_rel32(pe.off_to_va(conv1_prep), width_entry_va) + nops(5))
    put(conv1_call, encode_call_rel32(pe.off_to_va(conv1_call), pe.off_to_va(funcs["convT64"][0])))
    put(conv1_type_off, encode_rip_lea(pe.off_to_va(conv1_type_off), int_type_va, 0x48, 0x15))
    put(fmt_load, encode_jmp_rel32(pe.off_to_va(fmt_load), fmt_entry_va) + nops(7))

    body_patched = bytes(body)
    sites.extend(
        (
            PatchSite(
                "pending-line",
                "model.compactingLabel -> elapsedSuffix(m, pad): `(8s ⋅ thinking)` faint aside",
                pe.off_to_va(head_start),
                head_start,
                None if body_orig == body_patched else body_orig,
                body_patched,
            ),
            PatchSite(
                "pending-line",
                "halloween.paint -> elapsedSuffix effort tables and state formats",
                pe.off_to_va(layout["elapsed_data"]),
                layout["elapsed_data"],
                recoverable(data, layout["elapsed_data"], data_blob),
                data_blob,
            ),
            PatchSite(
                "pending-line",
                "halloween.paint -> elapsedSuffix adaptive selector and effort matcher",
                pe.off_to_va(layout["elapsed_code"]),
                layout["elapsed_code"],
                recoverable(data, layout["elapsed_code"], code_bytes),
                code_bytes,
            ),
        )
    )
    return tuple(sites)


def _resolve_tool_mark_sites(
    data: bytes | bytearray, pe: PEInfo, funcs: dict[str, tuple[int, int]]
) -> tuple[PatchSite, ...]:
    """Sites #57: `⋆` for `●` and `⊹` for `○` in transcript/step marks, plus `✦` for Swarm's status row."""
    _, _, at, _ = _gemini_fill(pe, funcs)
    all_symbols = all_known_symbols()

    star: dict[int, int] = {}
    solid_va = None
    mrd = funcs["markRunningDot"]
    for circle, mark in TOOL_MARKS.items():
        c_bytes = circle.encode()
        m_bytes = mark.encode()
        mark_va = at[m_bytes]
        hits: set[int] = set()
        for _, _, _, tva in find_rip_leas(data, pe, mrd):
            if tva == mark_va:
                hits.add(tva)
            else:
                toff = pe.try_va_to_off(tva)
                if toff is not None and data[toff : toff + 3] in (c_bytes, m_bytes):
                    hits.add(tva)
        if len(hits) != 1:
            raise RuntimeError(f"render.RunningDot: expected 1 `{circle}` ref, found {len(hits)}")
        circle_va = hits.pop()
        if circle == "●":
            solid_va = circle_va
        star[circle_va] = mark_va
    star.update({v: v for v in list(star.values())})

    sites: list[PatchSite] = []
    for name in TOOL_MARK_FUNCS:
        if name not in funcs:
            continue
        lo, hi = funcs[name]
        found = 0
        for off, rex, modrm, tva in find_rip_leas(data, pe, (lo, hi)):
            star_va = star.get(tva)
            if star_va is None:
                continue
            patched = encode_rip_lea(pe.off_to_va(off), star_va, rex, modrm)
            glyph = next(m for m in TOOL_MARKS.values() if at[m.encode()] == star_va)
            sites.append(
                PatchSite(
                    "tool-marks",
                    f"{all_symbols[name].rsplit('/', 1)[1]} @+{off - lo:#x} -> `{glyph}`",
                    pe.off_to_va(off),
                    off,
                    recoverable(data, off, patched),
                    patched,
                )
            )
            found += 1
        if not found:
            raise RuntimeError(f"{all_symbols[name]} no longer loads a status circle")

    if "markSwarmRow" in funcs and solid_va is not None:
        lo, hi = funcs["markSwarmRow"]
        swarm_va = at[SWARM_MARK.encode()]
        found = 0
        for off, rex, modrm, tva in find_rip_leas(data, pe, (lo, hi)):
            if tva not in (solid_va, swarm_va):
                continue
            patched = encode_rip_lea(pe.off_to_va(off), swarm_va, rex, modrm)
            sites.append(
                PatchSite(
                    "tool-marks",
                    f"{all_symbols['markSwarmRow'].rsplit('/', 1)[1]} @+{off - lo:#x} -> `{SWARM_MARK}`",
                    pe.off_to_va(off),
                    off,
                    recoverable(data, off, patched),
                    patched,
                )
            )
            found += 1
        if not found:
            raise RuntimeError(f"{all_symbols['markSwarmRow']} no longer loads a status circle")

    return tuple(sites)
