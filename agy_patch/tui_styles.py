"""TUI style, palette, command-elbow, DEC 2031 color-scheme, adaptive code-theme, and statusline-refresh resolvers."""

from __future__ import annotations

import struct

from .asm import (
    LDR_X_ANY_OFFSET,
    LIPGLOSS_COPY_LOOP_X5_X4_ORIG,
    NOP,
    VM_BASE,
    PatchSite,
    _adrp_add_at,
    _calls_to,
    _decode_sp_add,
    _decode_x27_sp_add,
    _encode_sp_add,
    _find_all,
    _frame_size,
    _go_frame,
    _go_struct_type,
    _ldr_sp,
    _recoverable,
    _section_file_bounds,
    _sp_slot,
    _str_sp,
    assert_unreachable,
    branch_target,
    decode_adrp_add,
    decode_branch_target,
    encode_adr,
    encode_adrp,
    encode_adrp_add,
    encode_b,
    encode_b_cond,
    encode_b_eq,
    encode_bl,
    find_unique_anchor,
    find_unique_words,
    fold_lipgloss_copy,
    fold_lipgloss_copy_x5_x4,
    go_type_descriptor,
    ldr_x,
    lipgloss_copy_loop_orig,
)
from .caves import CODE_THEME_LEAF_ROOM, _code_theme_leaf_base, _halloween_logo_slices

# Sites #48a-#48d constants
STYLES_ELBOW = 0x510
COMMAND_ELBOW = "  ⎿  ".encode()
COPY_STYLE = 0xD2800158  # mov x24, #0xa (one Style)

# Sites #41-#47 constants
FOCUS_MODE, COLOR_SCHEME_MODE = b"1004", b"2031"

# Site #58a constant
CODE_COMMENT_GRAY = (
    b'<entry type="Comment" style="italic #999999"/>',
    b'<entry type="Comment" style="italic #979797"/>',
)


def _copy_styles_insn(data: bytes | bytearray, rs_bounds: tuple[int, int]) -> int:
    """The `mov x24, #N` opening a whole-Styles NEON copy loop (0x33f through v1.5.9, 0x349 in v1.5.10+)."""
    found = {
        w
        for o in range(rs_bounds[0], rs_bounds[1] - 12, 4)
        if ((w := struct.unpack_from("<I", data, o)[0]) & 0xFFE0001F) == 0xD2800018
        and ((w >> 5) & 0xFFFF) >= 0x200
        and struct.unpack_from("<I", data, o + 4)[0] & 0xFFFFFC1F == 0xACC14410
    }
    if len(found) != 1:
        raise RuntimeError(f"resolveStyles: expected one whole-Styles copy loop count, found {[hex(x) for x in found]}")
    return found.pop()


def _copy_source(data: bytes | bytearray, loop_off: int) -> tuple[int, int, int, int] | None:
    """The `add xN, sp, ...` that sets the source of the copy loop at `loop_off`: (offset, size, xN, sp offset).

    The loop body starts `ldp q16, q17, [xN], #0x20`; xN must be the register the `add` sets.
    """
    src_reg = (struct.unpack_from("<I", data, loop_off + 4)[0] >> 5) & 0x1F
    for off in range(loop_off - 4, loop_off - 16, -4):
        dec = _decode_sp_add(data, off)
        if dec and off + dec[0] == loop_off and dec[1] == src_reg:
            return off, *dec
    return None


def _styles_in_frame(data: bytes | bytearray, bounds: tuple[int, int], copy_styles: int) -> int:
    """sp offset of a Styles held in the frame: the source of its one whole-Styles copy."""
    words = range(bounds[0], bounds[1], 4)
    bases = {src[3] for o in words if struct.unpack_from("<I", data, o)[0] == copy_styles and (src := _copy_source(data, o))}
    if len(bases) != 1:
        raise RuntimeError(f"Expected one by-value Styles at {hex(VM_BASE + bounds[0])}, found {len(bases)}")
    return bases.pop()


def _styles_param(data: bytes | bytearray, caller: tuple[int, int], callee: tuple[int, int], copy_styles: int) -> int:
    """sp offset, inside `callee`, of the Styles that `caller` passes it by value.

    The caller copies Styles to its own `sp + D` before each `bl`; the callee sees that at `sp + frame + D`.
    D comes from the copy itself, since other by-value arguments can precede Styles.
    """
    dests = set()
    for off in range(caller[0], caller[1], 4):
        w = struct.unpack_from("<I", data, off)[0]
        if w >> 26 != 0x25 or branch_target(w, off) != callee[0]:
            continue
        loop = next((o for o in range(off - 4, off - 160, -4) if struct.unpack_from("<I", data, o)[0] == copy_styles), None)
        src = _copy_source(data, loop) if loop else None
        stp_base = (struct.unpack_from("<I", data, loop + 8)[0] >> 5) & 0x1F if loop else None
        dest = _decode_sp_add(data, src[0] - 4) if src else None
        if dest is None or dest[1] != stp_base:
            raise RuntimeError(f"Cannot find where {hex(VM_BASE + caller[0])} places Styles for {hex(VM_BASE + callee[0])}")
        dests.add(dest[2])
    if len(dests) != 1:
        raise RuntimeError(f"Expected one Styles placement for {hex(VM_BASE + callee[0])}, found {sorted(dests)}")
    return _frame_size(data, callee) + dests.pop()


def _resolve_statusline_refresh_sites(
    data: bytes | bytearray, funcs: dict[str, tuple[int, int]]
) -> PatchSite:
    """Site #15: 15-second idle statusline refresh in store.(*Manager).userInputLoop.

    Through v1.5.25 the loop carried two identical 60-byte islands (the handlers of two select
    cases); the patch overwrote the second with a keepalive-aware gate and left the first as its
    fall-through. Since v1.5.26 the loop is a wider select whose ticker case shares an equivalent
    56-byte handler with the next case; the gate overwrites the ticker case's copy and branches to
    the untouched twin. Both paths derive the runner load, the lastRun load, and the call targets
    from the binary; only the placement differs.
    """
    u_start, u_end = funcs["userInputLoop"]
    t_start, t_end = funcs["triggerStatusLineUpdate"]
    r_start, r_end = funcs["StatusLineRunnerRun"]
    time_since_off = funcs["timeSince"][0]
    time_since_va = VM_BASE + time_since_off
    trigger_va = VM_BASE + t_start

    bl_since_hits = [
        off
        for off in range(r_start + 8, r_end, 4)
        if (w := struct.unpack_from("<I", data, off)[0]) >> 26 == 0x25 and branch_target(w, off) == time_since_off
    ]
    if len(bl_since_hits) != 1:
        raise RuntimeError(
            f"Expected 1 `bl time.Since` in StatusLineRunner.Run ({hex(r_start)}..{hex(r_end)}), got {len(bl_since_hits)}"
        )
    bl_since_off = bl_since_hits[0]
    w_ldr, w_ldp = struct.unpack_from("<II", data, bl_since_off - 8)
    ldr_off = ((w_ldr >> 10) & 0xFFF) * 8
    ldp_imm = (w_ldp >> 15) & 0x7F
    if ldp_imm & 0x40:
        ldp_imm -= 0x80
    ldp_off = ldp_imm * 8
    if (
        (w_ldr & 0xFFC003FF) != 0xF9400002  # ldr x2, [x0, #lastRun+16]
        or (w_ldp & 0xFFC07FFF) != 0xA9400400  # ldp x0, x1, [x0, #lastRun]
        or ldr_off != ldp_off + 16
    ):
        raise RuntimeError(
            f"Unexpected lastRun load before `bl time.Since` in StatusLineRunner.Run: {w_ldr:#010x} {w_ldp:#010x}"
        )
    load_last_run = bytes(data[bl_since_off - 8 : bl_since_off])

    trig_nop_off = (
        find_unique_anchor(
            data,
            (t_start, t_end),
            bytes.fromhex("1f2003d51f2003d5"),
            "Site 15 (triggerStatusLineUpdate runner ldr)",
        )
        - 12
    )
    (ldr_runner_insn,) = struct.unpack_from("<I", data, trig_nop_off)
    ldr_x0_runner = struct.pack("<I", (ldr_runner_insn & ~0x1F) | 0)
    if (struct.unpack("<I", ldr_x0_runner)[0] & 0x3E0) != 0:  # the gate bases the load on x0
        raise RuntimeError(
            f"Site 15: runner load in triggerStatusLineUpdate does not base on x0: {ldr_runner_insn:#010x}"
        )

    # v1.5.25 and earlier: two identical 60-byte islands; overwrite the second, fall into the first.
    s15_blk_matches: list[int] = []
    for off in range(u_start, u_end - 120, 4):
        if (
            data[off + 8 : off + 12] == bytes.fromhex("00003fd6")
            and struct.unpack_from("<I", data, off + 20)[0] & LDR_X_ANY_OFFSET == ldr_x(0, 0)
            and data[off + 24 : off + 28] == bytes.fromhex("e00000b4")
            and data[off + 32 : off + 36] == bytes.fromhex("610000b4")
            and data[off + 40 : off + 44] == bytes.fromhex("03000014")
        ):
            s15_blk_matches.append(off)
    if len(s15_blk_matches) in (1, 2) and (
        len(s15_blk_matches) == 1 or s15_blk_matches[1] == s15_blk_matches[0] + 60
    ):
        blk1_off = s15_blk_matches[0]
        s15_off = blk1_off + 60
        blk1_va = VM_BASE + blk1_off
        s15_va = VM_BASE + s15_off

        b1 = bytearray(data[blk1_off : blk1_off + 60])
        for idx in (16, 48, 56):
            (w,) = struct.unpack_from("<I", b1, idx)
            struct.pack_into("<I", b1, idx, w - 15)
        (w36,) = struct.unpack_from("<I", b1, 36)
        struct.pack_into("<I", b1, 36, w36 - (15 << 5))
        s15_orig = bytes(b1)

        ldr_x0_m = bytes(data[blk1_off + 12 : blk1_off + 16])
        s15_patched = (
            ldr_x0_m
            + ldr_x0_runner
            + bytes.fromhex("e0fdffb4")
            + load_last_run
            + encode_bl(s15_va + 0x14, time_since_va)
            + bytes.fromhex("41c2afd26100c0f21f0001eb0bfdff54")
            + ldr_x0_m
            + encode_bl(s15_va + 0x2C, trigger_va)
            + encode_b(s15_va + 0x30, blk1_va)
            + bytes.fromhex("1f2003d51f2003d5")
        )

        return PatchSite(
            domain="statusline-refresh",
            name="store.(*Manager).userInputLoop -> 15s idle statusline refresh",
            va=s15_va,
            offset=s15_off,
            original=s15_orig,
            patched=s15_patched,
        )

    return _resolve_site_15_ticker_gate(
        data, (u_start, u_end), ldr_x0_runner, load_last_run, time_since_va, trigger_va
    )


def _resolve_site_15_ticker_gate(
    data: bytes | bytearray,
    u_bounds: tuple[int, int],
    ldr_x0_runner: bytes,
    load_last_run: bytes,
    time_since_va: int,
    trigger_va: int,
) -> PatchSite:
    """Site #15 on the reworked (v1.5.26+) userInputLoop: gate the ticker case's handler.

    The loop is a select over N case channels. Chain, each step failing loudly when it moves:
    prologue `str x0, [sp, #MGR]` (manager slot) -> 500ms `time.NewTicker` slot -> `Ticker.C`
    channel slot -> select-case slot -> selectgo case-array base and count -> case index ->
    dispatch targets for the index and the index+1 -> the two equivalent handler copies. The gate
    overwrites the ticker case's 56-byte copy and branches to the untouched twin.
    """
    u_start, u_end = u_bounds
    word = lambda off: struct.unpack_from("<I", data, off)[0]

    def _unique(hits: list[int], label: str) -> int:
        if len(hits) != 1:
            raise RuntimeError(f"Site 15 (reworked loop): expected 1 {label}, got {len(hits)}")
        return hits[0]

    # 1. Manager slot: the first `str x0, [sp, #S]` of the prologue.
    mgr_slot = _unique(
        [s[1] for off in range(u_start, u_start + 0x40, 4) if (s := _sp_slot(word(off), 0xF90003E0)) and s[0] == 0],
        "`str x0, [sp, #S]` in the userInputLoop prologue",
    )

    # 2. Ticker slot: `mov x0, #0x6500; movk x0, #0x1dcd, lsl #16; bl <NewTicker>; str x0, [sp, #T]`.
    tick_slot = _unique(
        [
            s[1]
            for off in range(u_start, u_start + 0x80, 4)
            if word(off) == 0xD28CA000
            and word(off + 4) == 0xF2A3B9A0
            and word(off + 8) >> 26 == 0x25
            and (s := _sp_slot(word(off + 12), 0xF90003E0))
            and s[0] == 0
        ],
        "500ms time.NewTicker setup near the prologue",
    )

    # 3. Ticker.C: `ldr xN, [sp, #T]; ldr xN, [xN]; str xN, [sp, #C]`.
    chan_slot = _unique(
        [
            s3[1]
            for off in range(u_start, u_end - 8, 4)
            if (s1 := _sp_slot(word(off), 0xF94003E0))
            and s1[1] == tick_slot
            and word(off + 4) == ldr_x(s1[0], s1[0])
            and (s3 := _sp_slot(word(off + 8), 0xF90003E0))
            and s3[0] == s1[0]
        ],
        f"Ticker.C load for slot 0x{tick_slot:x}",
    )

    # 4. Case slot: `ldr xM, [sp, #C]; str xM, [sp, #E]` — the select case the ticker feeds.
    case_slot = _unique(
        [
            s2[1]
            for off in range(u_start, u_end - 4, 4)
            if (s1 := _sp_slot(word(off), 0xF94003E0))
            and s1[1] == chan_slot
            and (s2 := _sp_slot(word(off + 4), 0xF90003E0))
            and s2[0] == s1[0]
        ],
        f"select-case store for channel slot 0x{chan_slot:x}",
    )

    # 5. selectgo: `mov x4, #N` (case count) with a bl within six instructions; the case-array base
    #    is the nearest preceding `add x0, sp, #B`. The ticker's case index must land in range.
    candidates = []
    for off in range(u_start, u_end - 4, 4):
        w = word(off)
        if (w & 0xFFE0001F) != 0xD2800004:  # mov x4, #N
            continue
        n = (w >> 5) & 0xFFFF
        if not 1 <= n <= 64:
            continue
        for ahead in range(4, 28, 4):
            if off + ahead + 4 > u_end or (word(off + ahead) >> 26) != 0x25:
                continue
            base = next(
                (
                    dec[2]
                    for back in range(4, 36, 4)
                    if (dec := _decode_sp_add(data, off + ahead - back)) is not None and dec[1] == 0
                ),
                None,
            )
            if base is not None and (case_slot - base) % 16 == 0 and 0 <= (case_slot - base) // 16 < n:
                candidates.append((base, n))
            break
    if len(candidates) != 1:
        raise RuntimeError(
            f"Site 15 (reworked loop): expected 1 selectgo with the ticker case in range, got {candidates}"
        )
    base, _ = candidates[0]
    case_index = (case_slot - base) // 16

    # 6. Dispatch: `cmp x0, #case_index` + b.eq -> handler; the same for case_index+1, the twin.
    def dispatch(const: int) -> int:
        cmp_word = 0xF100001F | (const << 10)
        targets = [
            VM_BASE + t
            for off in range(u_start, u_end - 4, 4)
            if word(off) == cmp_word
            and (word(off + 4) & 0xFF00001F) == 0x54000000
            and (t := branch_target(word(off + 4), off + 4)) is not None
        ]
        if len(targets) != 1:
            raise RuntimeError(f"Site 15 (reworked loop): expected 1 dispatch for case {const}, got {len(targets)}")
        return targets[0]

    handler_va = dispatch(case_index)
    twin_va = dispatch(case_index + 1)
    handler_off = handler_va - VM_BASE
    twin_off = twin_va - VM_BASE

    # 7. The gate: 15s since the last statusline update -> triggerStatusLineUpdate, then the twin.
    handler_len = next(
        (
            i + 4
            for i in range(52, min(160, u_end - max(handler_off, twin_off)), 4)
            if word(twin_off + i) >> 26 == 0x05
            and (t := branch_target(word(twin_off + i), twin_off + i)) is not None
            and u_start <= t < min(handler_off, twin_off)
        ),
        None,
    )
    if handler_len is None:
        raise RuntimeError(f"Site 15 (reworked loop): twin {hex(twin_va)} has no loop-back branch within 160B")
    assert_unreachable(
        data,
        u_bounds,
        (handler_off + 4, handler_off + handler_len),
        "Site 15 (reworked loop) handler interior",
    )
    gate_va = VM_BASE + handler_off
    cbz_words = (twin_va - (gate_va + 8)) // 4
    blt_words = (twin_va - (gate_va + 36)) // 4
    if not (-(1 << 18) <= cbz_words < (1 << 18)) or not (-(1 << 18) <= blt_words < (1 << 18)):
        raise RuntimeError(
            f"Site 15 (reworked loop): twin {hex(twin_va)} out of 19-bit branch range from {hex(gate_va)}"
        )
    mgr_load = struct.pack("<I", _ldr_sp(0, mgr_slot))
    gate = (
        mgr_load
        + ldr_x0_runner
        + struct.pack("<I", 0xB4000000 | ((cbz_words & 0x7FFFF) << 5))  # cbz x0, twin
        + load_last_run
        + encode_bl(gate_va + 20, time_since_va)
        + bytes.fromhex("41c2afd26100c0f21f0001eb")  # mov x1, #15s; cmp x0, x1
        + encode_b_cond(gate_va + 36, twin_va, 0xB)  # b.lt twin
        + mgr_load
        + encode_bl(gate_va + 44, trigger_va)
        + encode_b(gate_va + 48, twin_va)
        + NOP
    )
    if len(gate) != 56:
        raise RuntimeError(f"Site 15 (reworked loop): gate is {len(gate)}B, expected 56B")

    canvas = bytes(data[handler_off : handler_off + 56])
    if canvas == gate:
        # Already patched (the status path): the gate replaced its own anchor, so recover the
        # original bytes from the untouched twin by re-encoding its branches for this position.
        orig_words = bytearray()
        for i in range(0, 56, 4):
            w = word(twin_off + i)
            if w >> 26 in (0x05, 0x25):
                t = branch_target(w, twin_off + i)
                if t is None:
                    raise RuntimeError("Site 15 (reworked loop): twin handler has an unexpected branch")
                enc = encode_bl if w >> 26 == 0x25 else encode_b
                orig_words += enc(gate_va + i, VM_BASE + t)
            else:
                orig_words += struct.pack("<I", w)
        original = bytes(orig_words)
    else:
        # Authoring path: the twin must be an equivalent handler across its full body — same
        # instructions, external branches compared by opcode and target — and must load the
        # manager from the prologue's slot within the 56-byte gate canvas.
        def shape(off: int) -> list:
            out = []
            for i in range(0, handler_len, 4):
                w = word(off + i)
                t = branch_target(w, off + i)
                if t is not None and not (off <= t < off + handler_len):
                    op = w & 0xFC000000 if w >> 26 in (0x05, 0x25) else (w & 0xFFF8001F if (w >> 25) & 0x3F == 0x1B else w & 0xFF00001F)
                    out.append(("br", op, VM_BASE + t))
                else:
                    out.append(w)
            return out

        if shape(handler_off) != shape(twin_off):
            raise RuntimeError(
                f"Site 15 (reworked loop): case {case_index} handler {hex(handler_va)} and twin {hex(twin_va)} differ"
            )
        if not any(canvas[i : i + 4] == mgr_load for i in range(0, 56, 4)):
            raise RuntimeError(
                f"Site 15 (reworked loop): case {case_index} handler does not load the manager from [sp, #0x{mgr_slot:x}]"
            )
        original = canvas

    return PatchSite(
        domain="statusline-refresh",
        name="store.(*Manager).userInputLoop -> 15s idle statusline refresh",
        va=gate_va,
        offset=handler_off,
        original=original,
        patched=gate,
    )


def _resolve_palette_and_typography_sites(
    data: bytes | bytearray, funcs: dict[str, tuple[int, int]]
) -> tuple[tuple[PatchSite, ...], tuple[PatchSite, ...], int, tuple[int, int]]:
    """Sites #12-#14, #16-#22 & #24-#34: `"terminal"` ANSI palette, `● Tool(xxx)` typography, and the user prompt bar."""
    word = lambda o: struct.unpack_from("<I", data, o)[0]
    # 12 & 13. types.init ("terminal" palette) ->
    #   Site 12: palette[+0x020] (Spinner shimmer & TUI Selector) from ANSI "12" to nil (Primary Foreground)
    #   Site 13: palette[+0x040] (User prompt) from ANSI "4" to nil (Primary Foreground)
    ti_start, ti_end = funcs["typesInit"]
    zero_loop_pat = bytes.fromhex("a30080d25f7c81a85f7c81a85f7c81a85f7c81a8630400d163ffffb5")
    s12_zero = data.find(zero_loop_pat, ti_start, ti_end)
    if s12_zero != -1:
        if data.find(zero_loop_pat, s12_zero + 1, ti_end) != -1:
            raise RuntimeError("Ambiguous anchor for Site 12 (types.init terminal palette[+0x020])")
        s12_base = s12_zero + len(zero_loop_pat)
        w_pal_base = word(s12_base - 0x20)
        if w_pal_base & 0xFFC003FF != 0x910003E2:  # add x2, sp, #pal_base
            raise RuntimeError("types.init: terminal palette zero-loop no longer opens with `add x2, sp, #imm`")
        pal_base = (w_pal_base >> 10) & 0xFFF

        def _find_pal_store(field_off: int, label: str) -> int:
            want = 0x910003FB | ((pal_base + field_off) << 10)  # add x27, sp, #(pal_base + field_off)
            hits = [
                o + 4
                for o in range(s12_base, min(s12_base + 0x80, ti_end - 4), 4)
                if word(o) == want and word(o + 4) in (0xA9000F62, 0xA9007F7F)
            ]
            if len(hits) != 1:
                raise RuntimeError(f"Expected 1 match for {label}, got {len(hits)}")
            return hits[0]

        s12_off = _find_pal_store(0x20, "Site 12 (types.init terminal palette[+0x020])")
        s13_off = _find_pal_store(0x40, "Site 13 (types.init terminal palette[+0x040])")
        s12_orig = s13_orig = bytes.fromhex("620f00a9")
        s12_patched = s13_patched = bytes.fromhex("7f7f00a9")
    else:
        # v1.5.28+: Go writes SchemeColors directly into runtime.mapassign("terminal") without a stack zero-loop.
        # Null out the `lipgloss.Color("12")` (Accent, +0x20) and `lipgloss.Color("4")` (UserFg, +0x40) calls before
        # their stack spills (setting both itab and data to nil cleanly before both write-barrier and direct paths).
        lc_off = funcs["lipglossColor"][0]
        term_assigns: list[int] = []
        for o in range(ti_start + 8, ti_end - 4, 4):
            if (word(o) >> 26) == 0x25 and (va := _adrp_add_at(data, o - 8, 2)) is not None:
                hdr_off = va - VM_BASE
                if 0 <= hdr_off <= len(data) - 16:
                    s_va, s_len = struct.unpack_from("<QQ", data, hdr_off)
                    s_off = s_va - VM_BASE
                    if s_len == 8 and 0 <= s_off <= len(data) - 8 and bytes(data[s_off : s_off + 8]) == b"terminal":
                        term_assigns.append(o)
        if len(term_assigns) != 1:
            raise RuntimeError(f"types.init: expected 1 mapassign for 'terminal' scheme, found {len(term_assigns)}")
        ma_off = term_assigns[0]
        nil_color = bytes.fromhex("e0031faae1031faa1f2003d51f2003d5")  # mov x0, xzr; mov x1, xzr; nop; nop

        def _is_color_call(call_site: int, expected: bytes) -> bool:
            if bytes(data[call_site : call_site + 16]) == nil_color:
                return True
            if (word(call_site + 12) >> 26) != 0x25 or branch_target(word(call_site + 12), call_site + 12) != lc_off:
                return False
            s_va = _adrp_add_at(data, call_site, 0)
            if s_va is None:
                return False
            s_off = s_va - VM_BASE
            w_len = word(call_site + 8)
            exp_len_insn = {1: 0xB24003E1, 2: 0xB27F03E1}.get(len(expected))
            return (
                w_len == exp_len_insn
                and 0 <= s_off <= len(data) - len(expected)
                and bytes(data[s_off : s_off + len(expected)]) == expected
            )

        # Anchor on Border = lipgloss.Color("8") which sits untouched directly between Accent ("12") and UserFg ("4").
        border_calls = [
            o - 12
            for o in range(max(ti_start + 12, ma_off - 0x220), ma_off, 4)
            if (word(o) >> 26) == 0x25
            and branch_target(word(o), o) == lc_off
            and _is_color_call(o - 12, b"8")
            and o - 12 >= ti_start + 0x18
            and _is_color_call(o - 12 - 0x18, b"12")
            and _is_color_call(o - 12 + 0x18, b"4")
        ]
        if len(border_calls) != 1:
            raise RuntimeError(f"types.init: expected 1 terminal Color('12')/Color('8')/Color('4') triad, found {len(border_calls)}")
        b_site = border_calls[0]
        s12_off, s13_off = b_site - 0x18, b_site + 0x18
        # Verify the spilled itab slots actually feed SchemeColors+0x20 (stp _, reg, [x0, #0x18]) and +0x40 ([x0, #0x38]).
        for site_off, stp_imm, label in ((s12_off, 0x18, "Site 12 (+0x20)"), (s13_off, 0x38, "Site 13 (+0x40)")):
            sp_itab = _sp_slot(word(site_off + 16), 0xF90003E0)
            sp_data = _sp_slot(word(site_off + 20), 0xF90003E0)
            if sp_itab is None or sp_itab[0] != 0 or sp_data is None or sp_data[0] != 1:
                raise RuntimeError(f"types.init: unexpected spill pair after {label}")
            want_ldr = 0xF94003E0 | ((sp_itab[1] // 8) << 10)
            matched_store = any(
                (word(j) & 0xFFFFFFE0) == want_ldr
                and (word(j + 4) & 0xFFFFFFE0) == (0xA9000000 | ((stp_imm // 8) << 15) | ((word(j) & 0x1F) << 10))
                for j in range(ma_off + 4, min(ti_end - 4, ma_off + 0x260), 4)
            )
            if not matched_store:
                raise RuntimeError(f"types.init: could not verify {label} spill [sp, #{hex(sp_itab[1])}] -> [x0, #{hex(stp_imm + 8)}]")
        s12_orig = _recoverable(data, s12_off, nil_color)
        s13_orig = _recoverable(data, s13_off, nil_color)
        s12_patched = s13_patched = nil_color
    s12_va = VM_BASE + s12_off
    s13_va = VM_BASE + s13_off

    # 14. render.resolveStyles ("terminal" scheme) -> mouse selection highlight uses native Reverse (\x1b[7m)
    rs_start, rs_end = funcs["resolveStyles"]
    # v1.5.30 also copies Selection into VimVisualSelection before returning Styles.
    # Match the field being assigned instead of its distance from the whole-Styles copy.
    types_base, _ = _section_file_bounds(data, "__DATA_CONST", "__go_type")
    _, _, _, style_fields = _go_struct_type(data, "*render.Styles", types_base)
    selection = next((off for _, name, _, _, off in style_fields if name == "Selection"), None)
    if selection is None or not 0 < selection <= 0xFFFF:
        raise RuntimeError("resolveStyles: missing or out-of-range Styles.Selection offset")
    mov_selection = 0xD2800000 | (selection << 5)  # mov xN, #offsetof(Styles.Selection)
    s14_matches: list[tuple[int, int, int]] = []
    pos = rs_start
    pat_len2 = bytes.fromhex("e1037fb2")
    s14_patched_head = 0xD2800018 | (0x08 << 5)
    while True:
        idx = data.find(pat_len2, pos, rs_end)
        if idx == -1:
            break
        if (
            idx + 0xE0 <= rs_end
            and data[idx - 0x98 : idx - 0x94] == bytes.fromhex("e10340b2")
            and data[idx - 0x44 : idx - 0x40] == bytes.fromhex("e10375b2")
            and data[idx + 0x54 : idx + 0x58] == bytes.fromhex("e10376b2")
        ):
            for co in range(idx + 0x5C, min(idx + 0x80, rs_end - 36), 4):
                if word(co + 36) & 0xFFFFFFE0 != mov_selection:
                    continue
                w0 = word(co)
                if w0 == COPY_STYLE:
                    sr, dr = (word(co + 4) >> 5) & 0x1F, (word(co + 8) >> 5) & 0x1F
                    if bytes(data[co : co + 36]) == lipgloss_copy_loop_orig(sr, dr):
                        s14_matches.append((co, sr, dr))
                        break
                elif w0 == s14_patched_head:
                    sr, dr = (word(co + 16) >> 5) & 0x1F, (word(co + 20) >> 5) & 0x1F
                    if bytes(data[co : co + 36]) == fold_lipgloss_copy(sr, dr, 0x08):
                        s14_matches.append((co, sr, dr))
                        break
        pos = idx + 1
    if len(s14_matches) != 1:
        raise RuntimeError(f"Expected 1 match for Site 14 (resolveStyles Selection), got {len(s14_matches)}")
    s14_off, s14_src_reg, s14_dst_reg = s14_matches[0]
    s14_va = VM_BASE + s14_off

    # 16, 19, 20, 21. render.resolveStyles -> locate the SchemeColors frame slot from the `mov x24, #5`
    # palette copy whose `pal + 0x40` load opens UserPrompt (`Bold` -> Site #21), followed by ToolName
    # (`pal + 0xD0` -> `pal + 0x10`, Site #19), ToolArgs (`pal + 0x120`, Site #20), and PromptChevron (Site #16).
    zero_loop_x5 = bytes.fromhex("450180d29f7c81a89f7c81a89f7c81a89f7c81a8a50400d165ffffb59f0000f9")
    pal_candidates: list[tuple[int, int, int]] = []  # (pal_sp, up_off, up_add_len)
    for o in range(rs_start, min(rs_start + 0x600, rs_end - 0x20), 4):
        if word(o) != 0xD28000B8:  # mov x24, #5 (368B SchemeColors copy)
            continue
        dst_reg = (word(o + 8) >> 5) & 0x1F  # stp q16, q17, [xD], #0x20
        pal_sp = None
        for back in range(o - 4, max(rs_start, o - 24), -4):
            dec = _decode_sp_add(data, back)
            if dec is not None and dec[1] == dst_reg:
                pal_sp = dec[2]
                break
        if pal_sp is None:
            continue
        for uo in range(o + 0x18, min(o + 0x400, rs_end - 0x80), 4):
            d27 = _decode_x27_sp_add(data, uo)
            if (
                d27 is not None
                and d27[1] == pal_sp + 0x40
                and word(uo + d27[0]) == 0xA9400F62  # ldp x2, x3, [x27]
            ):
                pal_candidates.append((pal_sp, uo, d27[0]))
                break
    unique_ups = {(p, u, l) for p, u, l in pal_candidates}
    if len(unique_ups) != 1:
        raise RuntimeError(f"resolveStyles: expected one UserPrompt color load after SchemeColors copy, found {len(unique_ups)}")
    pal_sp, up_off, _ = unique_ups.pop()
    z_off = data.find(zero_loop_x5, up_off, rs_end)
    if z_off == -1:
        raise RuntimeError("Site 16 (resolveStyles zero_loop_x5) not found")
    s16_off = z_off - 0x2C
    s16_va = VM_BASE + s16_off

    # 17 & 18. render.glamourStyle (v1.5.14+) / render.glamourStyleForScheme (v1.5.13) ->
    # decouple inline `code` (Code.Color) from palette[+0x020] (Accent) to palette[+0x0d0] (ToolFg, ANSI 3)
    if "glamourStyle" in funcs:
        gs_name = "render.glamourStyle"
        gs_start, gs_end = funcs["glamourStyle"]
        gs_pal_off = _go_frame(data, (gs_start, gs_end)) + 8
        gs_acc_off = gs_pal_off + 0x20
        gs_tool_off = gs_pal_off + 0xD0
        w_acc_ldr = 0xF94003E1 | ((gs_acc_off // 8) << 10)
        w_tool_ldr = 0xF94003E1 | ((gs_tool_off // 8) << 10)
        if gs_tool_off <= 0x1F8:
            w_acc_s18 = 0xA94007E0 | ((gs_acc_off // 8) << 15)
            w_tool_s18 = 0xA94007E0 | ((gs_tool_off // 8) << 15)
            s18_extra = lambda o: True
        else:
            if gs_tool_off > 0xFFF:
                raise RuntimeError(f"{gs_name}: palette slot {hex(gs_tool_off)} exceeds 12-bit add immediate")
            # Frame > 0x1f8: ARM64 ldp imm7 cannot reach; Go emits `add x27, sp, #off; ldp x0, x1, [x27]`
            w_acc_s18 = 0x910003FB | (gs_acc_off << 10)
            w_tool_s18 = 0x910003FB | (gs_tool_off << 10)
            s18_extra = lambda o: word(o + 0x34) == 0xA9400760
        s17_matches = [
            o
            for o in range(gs_start, gs_end - 0x38, 4)
            if word(o) in (w_acc_ldr, w_tool_ldr)
            and word(o + 4) & 0xFF00001F == 0xB4000001
            and word(o + 0x18) == 0xB27C03E0
            and word(o + 0x30) in (w_acc_s18, w_tool_s18)
            and s18_extra(o)
        ]
        if len(s17_matches) != 1:
            raise RuntimeError(f"Expected 1 match for Site 17 ({gs_name} Code.Color check), got {len(s17_matches)}")
        s17_off = s17_matches[0]
        s18_off = s17_off + 0x30
        s17_orig, s17_patched = struct.pack("<I", w_acc_ldr), struct.pack("<I", w_tool_ldr)
        s18_orig, s18_patched = struct.pack("<I", w_acc_s18), struct.pack("<I", w_tool_s18)
    else:
        gs_name = "render.glamourStyleForScheme"
        gs_start, gs_end = funcs["glamourStyleForScheme"]
        s17_matches = [
            o
            for o in range(gs_start, gs_end - 0x24, 4)
            if word(o) in (0xF9402FE1, 0xF94087E1)
            and word(o + 4) & 0xFF00001F == 0xB4000001
            and word(o + 8) == 0xB27C03E0
            and word(o + 0x20) in (0xA94587E0, 0xA95087E0)
        ]
        if len(s17_matches) != 1:
            raise RuntimeError(f"Expected 1 match for Site 17 ({gs_name} Code.Color check), got {len(s17_matches)}")
        s17_off = s17_matches[0]
        s18_off = s17_off + 0x20
        s17_orig, s17_patched = bytes.fromhex("e12f40f9"), bytes.fromhex("e18740f9")
        s18_orig, s18_patched = bytes.fromhex("e08745a9"), bytes.fromhex("e08750a9")
    s17_va = VM_BASE + s17_off
    s18_va = VM_BASE + s18_off

    # 19 & 20. render.resolveStyles ->
    #   Site 19: Styles[+0x0288] (ToolName `Bash`/`Edit`/`Read`) reads palette[+0x010] (colorless Bold)
    #   Site 20: Styles[+0x0510] (ToolArgs `(xxx)` & CoT header) uses native terminal Faint (\x1b[2m)
    s19_hits = [
        (o, d[0], d[1])
        for o in range(up_off + 0x80, min(up_off + 0x160, rs_end - 8), 4)
        if (d := _decode_x27_sp_add(data, o)) is not None
        and d[1] in (pal_sp + 0xD0, pal_sp + 0x10)
        and word(o + d[0]) == 0xA9400F62  # ldp x2, x3, [x27]
    ]
    if len(s19_hits) != 1:
        raise RuntimeError(f"resolveStyles: expected one ToolName color load after UserPrompt, found {len(s19_hits)}")
    s19_off, _, _ = s19_hits[0]
    s19_va = VM_BASE + s19_off
    if ((pal_sp + 0xD0) >> 12) != ((pal_sp + 0x10) >> 12):
        raise RuntimeError(f"resolveStyles: ToolName palette slots {hex(pal_sp + 0xD0)} and {hex(pal_sp + 0x10)} cross 4KB boundary")
    s19_orig = struct.pack("<I", 0x910003FB | (((pal_sp + 0xD0) & 0xFFF) << 10))
    s19_patched = struct.pack("<I", 0x910003FB | (((pal_sp + 0x10) & 0xFFF) << 10))

    s20_loads = [
        (o, d[0])
        for o in range(s19_off + 0x80, min(s19_off + 0x180, rs_end - 0x50), 4)
        if (d := _decode_x27_sp_add(data, o)) is not None
        and d[1] == pal_sp + 0x120
        and word(o + d[0]) == 0xA9400F62  # ldp x2, x3, [x27]
    ]
    if len(s20_loads) != 1:
        raise RuntimeError(f"resolveStyles: expected one ToolArgs color load after ToolName, found {len(s20_loads)}")
    ta_off = s20_loads[0][0]
    s20_pat_folded = fold_lipgloss_copy_x5_x4(0x20)
    s20_hits = [
        o
        for o in range(ta_off + 0x10, min(ta_off + 0x60, rs_end - 36), 4)
        if bytes(data[o : o + 36]) in (LIPGLOSS_COPY_LOOP_X5_X4_ORIG, s20_pat_folded)
    ]
    if len(s20_hits) != 1:
        raise RuntimeError(f"resolveStyles: expected one ToolArgs copy loop after pal+0x120 load, found {len(s20_hits)}")
    s20_off = s20_hits[0]
    s20_va = VM_BASE + s20_off

    # 21. render.resolveStyles -> Styles[+0x0000] (UserPrompt) Regular weight + adaptive 256-color background
    lc_start, _ = funcs["lipglossColor"]
    itab_va = decode_adrp_add(data, lc_start + 0xD0)
    ext_color_type_va = struct.unpack_from("<Q", data, itab_va - VM_BASE + 8)[0]
    bg_byte_va = _halloween_logo_slices(data, funcs)[0][2] + 23
    if data[bg_byte_va - VM_BASE] != 0:
        raise RuntimeError(f"bar-color slot {hex(bg_byte_va)} is not zero-initialized in __DATA,__data")
    bg_byte_imm12 = bg_byte_va & 0xFFF

    s21_hits = [
        o
        for o in range(up_off + 0x30, min(up_off + 0x80, rs_end - 20), 4)
        if word(o) in (0xB24003E1, 0xB27503E1)
        and word(o + 4) & 0x9F00001F == 0x90000002
        and word(o + 8) & 0xFFC003FF == 0x91000042
        and word(o + 12) & 0x9F00001F == 0x90000003
        and word(o + 16) & 0xFFC003FF == 0x91000063
    ]
    if len(s21_hits) != 1:
        raise RuntimeError(f"resolveStyles: UserPrompt no longer sets Bold where Site 21 expects it (found {len(s21_hits)})")
    s21_off = s21_hits[0]
    s21_va = VM_BASE + s21_off
    s21_orig = bytes(data[s21_off : s21_off + 20])
    s21_patched = (
        bytes.fromhex("e10375b2")
        + encode_adrp_add(s21_va + 4, ext_color_type_va, 2)
        + encode_adrp_add(s21_va + 12, bg_byte_va, 3)
    )
    if s21_orig == s21_patched:
        s21_orig = None

    # 22, 24, 25. render.renderUserPrompt
    rup_bounds = funcs["renderUserPrompt"]
    rup_start, rup_end = rup_bounds
    rup_styles_off = _go_frame(data, rup_bounds) + 8
    ldrb_w5_x4 = struct.pack("<I", 0x39400085 | (bg_byte_imm12 << 10))
    strb_w5_x4 = struct.pack("<I", 0x39000085 | (bg_byte_imm12 << 10))
    s24_literals = bytes.fromhex("1b5b326d3e201b5b32326d000a0a0a00")

    def _decode_sp_mem(off: int, *, store: bool) -> tuple[int, int, int] | None:
        base_sp = 0xF90003E0 if store else 0xF94003E0
        base_x27 = 0xF9000360 if store else 0xF9400360
        w0 = word(off)
        if w0 & 0xFFC003E0 == base_sp:
            return 4, w0 & 0x1F, ((w0 >> 10) & 0xFFF) * 8
        if w0 & 0xFFC003FF == 0x914003FB and off + 4 < rup_end:
            w1 = word(off + 4)
            if w1 & 0xFFC003E0 == base_x27:
                return 8, w1 & 0x1F, (((w0 >> 10) & 0xFFF) << 12) + ((w1 >> 10) & 0xFFF) * 8
        return None

    legacy_anchor = bytes.fromhex("430800d1e38301f9")
    if data.find(legacy_anchor, rup_start, rup_end) != -1:
        s24_off = find_unique_anchor(
            data,
            rup_bounds,
            legacy_anchor,
            "Site 24 (renderUserPrompt rule block)",
        )
        s24_va = VM_BASE + s24_off
        s24_orig = bytes(data[s24_off : s24_off + 72])
        w_slice, w_rule_ptr, w_rule_len = (
            struct.unpack_from("<I", data, s24_off + 0x5C)[0],
            struct.unpack_from("<I", data, s24_off + 0x6C)[0],
            struct.unpack_from("<I", data, s24_off + 0x70)[0],
        )
        if (
            w_slice & 0xFFC003FF != 0x910003E0
            or w_rule_ptr & 0xFFC003FF != 0xF90003E0
            or w_rule_len & 0xFFC003FF != 0xF90003E1
        ):
            raise RuntimeError("renderUserPrompt: rule slice or string spill slots moved")
        rup_slice_slot = (w_slice >> 10) & 0xFFF
        rup_rule_ptr_slot = ((w_rule_ptr >> 10) & 0xFFF) * 8
        rup_rule_len_slot = ((w_rule_len >> 10) & 0xFFF) * 8
        add_x4_styles = struct.pack("<I", 0x910003E4 | (rup_styles_off << 10))
        zero_rule_slots = struct.pack(
            "<III",
            _str_sp(31, rup_slice_slot),
            _str_sp(31, rup_rule_ptr_slot),
            _str_sp(31, rup_rule_len_slot),
        )
        s24_patched = (
            encode_adrp(s24_va, bg_byte_va, 4)
            + ldrb_w5_x4
            + bytes.fromhex("bf000071a61d8052c500851a")
            + strb_w5_x4
            + add_x4_styles
            + bytes.fromhex("050085d2850000f9823c00f9")
            + zero_rule_slots
            + bytes.fromhex("10000014")
            + s24_literals
        )
    else:
        # v1.5.32+: upstream extracted `render.userPromptSeparator(termWidth, styles)` so the
        # 72B call block (whole-Styles copy + bl + rule.ptr/len stores) sits right before the
        # `termWidth <= 2` test, and `styles` sits past 0x11000 (needs 2-insn sp add).
        if "userPromptSeparator" not in funcs:
            raise RuntimeError("Site 24 (renderUserPrompt): missing render.userPromptSeparator symbol")
        cmp_hits = [
            (o, branch_target(word(o + dec[0] + 4), o + dec[0] + 4))
            for o in range(rup_start + 72, rup_end - 16, 4)
            if (dec := _decode_sp_mem(o, store=False)) is not None
            and word(o + dec[0]) == (0xF100081F | (dec[1] << 5))  # cmp xR, #2
            and (word(o + dec[0] + 4) & 0xFF00001F) == 0x5400000D  # b.le fast_exit
        ]
        if len(cmp_hits) != 1 or cmp_hits[0][1] is None:
            raise RuntimeError(f"Site 24 (renderUserPrompt): expected 1 `termWidth <= 2` check, found {len(cmp_hits)}")
        s24_end, fast_exit = cmp_hits[0]
        s24_off = s24_end - 72
        s24_va = VM_BASE + s24_off
        s24_orig = bytes(data[s24_off : s24_off + 72])

        # Recover slice & rule spill slots from the untouched `termWidth <= 2` fast exit so
        # both stock and already-patched binaries resolve identically.
        slice_dec = _decode_x27_sp_add(data, fast_exit)
        if slice_dec is None or word(fast_exit + slice_dec[0]) != 0xA9007F7F:
            raise RuntimeError("renderUserPrompt: unexpected [1]string slice init in termWidth <= 2 path")
        rup_slice_slot = slice_dec[1]
        cat3_calls = [
            c for c in _calls_to(data, (fast_exit, min(rup_end, fast_exit + 0x100)), funcs["concatstring3"][0])
            if word(c + 4) == 0xA97FFBFD  # ldp x29, x30, [sp, #-0x8]
        ]
        if len(cat3_calls) != 1:
            raise RuntimeError(f"renderUserPrompt: expected 1 concatstring3 in termWidth <= 2 path, found {len(cat3_calls)}")
        fast_cat3 = cat3_calls[0]
        ptr_dec = _decode_sp_mem(fast_cat3 - 8, store=False)
        len_dec = _decode_sp_mem(fast_cat3 - 40, store=False)
        if ptr_dec is None or ptr_dec[:2] != (8, 1) or len_dec is None or len_dec[:2] != (8, 2):
            raise RuntimeError("renderUserPrompt: rule.ptr / rule.len loads moved in termWidth <= 2 path")
        rup_rule_ptr_slot, rup_rule_len_slot = ptr_dec[2], len_dec[2]
        ptr_delta = rup_styles_off - rup_rule_ptr_slot
        len_delta = rup_styles_off - rup_rule_len_slot
        if not (1 <= ptr_delta <= 256 and 1 <= len_delta <= 256):
            raise RuntimeError(
                f"renderUserPrompt: rule spill deltas ({hex(ptr_delta)}, {hex(len_delta)}) outside STUR range"
            )
        if rup_styles_off <= 0xFFF:
            raise RuntimeError(f"renderUserPrompt: unexpected small frame styles offset {hex(rup_styles_off)}")
        zero_rule_slots = struct.pack(
            "<II",
            0xF8000000 | (((-ptr_delta) & 0x1FF) << 12) | (4 << 5) | 31,  # stur xzr, [x4, #-ptr_delta]
            0xF8000000 | (((-len_delta) & 0x1FF) << 12) | (4 << 5) | 31,  # stur xzr, [x4, #-len_delta]
        )
        s24_patched = (
            encode_adrp(s24_va, bg_byte_va, 4)
            + ldrb_w5_x4
            + bytes.fromhex("bf000071a61d8052c500851a")
            + strb_w5_x4
            + _encode_sp_add(8, 4, rup_styles_off)
            + bytes.fromhex("050085d2850000f9823c00f9")
            + zero_rule_slots
            + encode_b(s24_va + 52, s24_va + 72)
            + s24_literals
        )
        if s24_orig != s24_patched:
            copy_styles = _copy_styles_insn(data, funcs["resolveStyles"])
            if not (
                word(s24_off) == 0x910023E1  # add x1, sp, #8
                and _decode_sp_add(data, s24_off + 4) == (8, 3, rup_styles_off)
                and word(s24_off + 12) == copy_styles
                and word(s24_off + 48) == 0xAA0203E0  # mov x0, x2 (proves x2 is live termWidth)
                and branch_target(word(s24_off + 52), s24_off + 52) == funcs["userPromptSeparator"][0]
                and _decode_sp_mem(s24_off + 56, store=True) == (8, 0, rup_rule_ptr_slot)
                and _decode_sp_mem(s24_off + 64, store=True) == (8, 1, rup_rule_len_slot)
            ):
                raise RuntimeError("Site 24 (renderUserPrompt): unexpected userPromptSeparator call block")
            assert_unreachable(data, rup_bounds, (s24_off + 4, s24_off + 72), "Site 24 (renderUserPrompt rule block)")

    if s24_orig == s24_patched:
        s24_orig = None
    chev_va = s24_va + 56
    nl3_va = s24_va + 68

    s22_pat_at = lambda off: encode_adr(VM_BASE + off, chev_va, 1) + bytes.fromhex("1f2003d5620180d2")
    s22_matches = [
        o
        for o in range(rup_start + 16, rup_end - 24, 4)
        if struct.unpack_from("<II", data, o - 8) == (0xA9007F7F, 0xAA1F03E0)
        and (
            _decode_x27_sp_add(data, o - 12) == (4, rup_slice_slot)
            or _decode_x27_sp_add(data, o - 16) == (8, rup_slice_slot)
        )
        and struct.unpack_from("<I", data, o + 12)[0] & 0xFFE0FFFF == 0xAA0003E3
        and branch_target(struct.unpack_from("<I", data, o + 20)[0], o + 20) == funcs["concatstring2"][0]
        and (
            bytes(data[o : o + 12]) == s22_pat_at(o)
            or (
                struct.unpack_from("<I", data, o + 8)[0] == 0xB27F03E2
                and bytes(data[decode_adrp_add(data, o) - VM_BASE :][:2]) == b"> "
            )
        )
    ]
    if len(s22_matches) != 1:
        raise RuntimeError(f"Expected 1 match for Site 22 (renderUserPrompt first line), got {len(s22_matches)}")
    s22_off = s22_matches[0]
    s22_va = VM_BASE + s22_off
    s22_patched = s22_pat_at(s22_off)
    s22_orig = _recoverable(data, s22_off, s22_patched)

    joins = _calls_to(data, rup_bounds, funcs["stringsJoin"][0])
    if len(joins) != 1:
        raise RuntimeError("renderUserPrompt: expected one strings.Join before the final rule concat")
    s25_off = joins[0] + 4
    s25_va = VM_BASE + s25_off
    if word(s25_off + 0x24) == 0xA97FFBFD:
        epi_off = s25_off + 0x24
        s25_orig = struct.pack("<I", _ldr_sp(2, rup_rule_len_slot))
    elif (
        s25_off + 0x30 <= rup_end
        and word(s25_off + 0x2C) == 0xA97FFBFD
        and branch_target(word(s25_off + 0x28), s25_off + 0x28) == funcs["concatstring3"][0]
        and (word(s25_off + 4) & 0xFFC003FF) == 0xF9400362
    ):
        epi_off = s25_off + 0x2C
        lo = ((word(s25_off + 4) >> 10) & 0xFFF) * 8
        hi = rup_rule_len_slot - lo
        if hi < 0 or (hi & 0xFFF) != 0 or (hi >> 12) > 0xFFF:
            raise RuntimeError(f"renderUserPrompt: cannot reconstruct rule.len load split for {hex(rup_rule_len_slot)}")
        s25_orig = struct.pack("<I", 0x914003FB | ((hi >> 12) << 10))
    else:
        raise RuntimeError("renderUserPrompt: expected epilogue after final rule concat")
    s25_patched = encode_b(s25_va, VM_BASE + epi_off)

    # 26-29. render.StickyPrompt & ConversationModel
    sp_start, sp_end = funcs["StickyPrompt"]
    s26_off = find_unique_anchor(
        data,
        funcs["StickyPrompt"],
        bytes.fromhex("e3e302f9"),
        "Site 26 (StickyPrompt chevron)",
    )
    s26_va = VM_BASE + s26_off
    s26_orig = bytes(data[s26_off : s26_off + 24])
    s26_patched = (
        bytes.fromhex("620180d2e30300aae40301aae0031faa")
        + encode_adr(s26_va + 16, chev_va, 1)
        + bytes.fromhex("1f2003d5")
    )

    s27_off = s26_off + 0x2C
    s27_va = VM_BASE + s27_off
    s27_orig = bytes(data[s27_off : s27_off + 16])
    s27_patched = bytes.fromhex("ff4701f9ff6b01f9ff5b01f904000014")

    s28_off = find_unique_anchor(
        data,
        (sp_start, s26_off + 0xB0),
        bytes.fromhex("e5230091e6430c91"),
        "Site 28 (StickyPrompt full-width style copy)",
    )
    s28_va = VM_BASE + s28_off
    s28_orig = bytes(data[s28_off : s28_off + 36])
    s28_patched = bytes.fromhex(
        "180085d2d80000f9f8df42f9d83c00f9980280d2d044c1acb04481ac180700d1b8ffffb5"
    )

    s29_off = s28_off + 0x3C
    s29_va = VM_BASE + s29_off
    s29_orig = bytes(data[s29_off : s29_off + 16])
    s29_patched = bytes.fromhex("ff7301f9ff8301f9ff6301f91f000014")
    sticky_cave = (s29_off + 0x10, s29_off + 0xC + 0x7C)
    assert_unreachable(data, (sp_start, sp_end), sticky_cave, "Site 29 dead span (StickyPrompt)")

    s30_off = find_unique_anchor(
        data,
        (s29_off, sp_end),
        bytes.fromhex("e36341f9040c01a9"),
        "Site 30 (StickyPrompt 1-line slice len)",
    )
    s30_va = VM_BASE + s30_off
    s30_orig = bytes.fromhex("e1037fb2")
    s30_patched = bytes.fromhex("e10340b2")

    # 31-33. ConversationModel 1-line sticky header height
    ph_start, ph_end = funcs["pinHeader"]
    s31_hits = [
        o
        for o in range(ph_start + 8, ph_end - 8, 4)
        if word(o - 8) & 0xFF00001F == 0xB4000000  # cbz x0, ...
        and word(o - 4) & 0xFFC003FF == 0xF94003E2  # ldr x2, [sp, #imm]
        and word(o) in (0xD1000842, 0xD1000442)  # sub x2, x2, #2 | #1
        and word(o + 4) == 0xF100005F  # cmp x2, #0
        and word(o + 8) == 0x9A9FC042  # csel x2, x2, xzr, gt
    ]
    if len(s31_hits) != 1:
        raise RuntimeError(f"Expected 1 match for Site 31 (pinHeader height), got {len(s31_hits)}")
    s31_off = s31_hits[0]
    s31_va = VM_BASE + s31_off

    s32_off = find_unique_words(
        data,
        funcs["stickyPromptItem"],
        ((ldr_x(2, 27), LDR_X_ANY_OFFSET),),
        "Site 32 (stickyPromptItem threshold)",
    )
    s32_va = VM_BASE + s32_off

    s33_off = find_unique_anchor(
        data,
        funcs["stickyPromptAt"],
        bytes.fromhex("fd2300d1"),
        "Site 33 (stickyPromptAt hit-test)",
    )
    s33_va = VM_BASE + s33_off

    # 34. store.(*Manager).SetTerminalBackground -> update adaptive user bar byte (237 Dark / 254 Light) + RerenderAll
    stb_start, stb_end = funcs["SetTerminalBackground"]
    rerender_va = VM_BASE + funcs["RerenderAll"][0]
    s34_off = (
        find_unique_anchor(
            data,
            (stb_start + 0x200, stb_end),
            bytes.fromhex("02008092e32b40f96400e2b88400028b"),
            "Site 34 (SetTerminalBackground adaptive bg update)",
        )
        - 28
    )
    s34_va = VM_BASE + s34_off
    s34_orig = bytes(data[s34_off : s34_off + 84])
    strb_w5_x27 = struct.pack("<I", 0x39000365 | (bg_byte_imm12 << 10))
    s34_patched = (
        s34_orig[:8]
        + bytes.fromhex("1f2003d5")
        + s34_orig[12:28]
        + bytes.fromhex("e5df4039bf040071a51d8052c61f8052a500861a")
        + encode_adrp(s34_va + 48, bg_byte_va, 27)
        + strb_w5_x27
        + s34_orig[56:80]
        + encode_bl(s34_va + 80, rerender_va)
    )

    pre_sites = (
        PatchSite(
            domain="palette-typography",
            name="types.init -> terminal palette[+0x020] (Spinner & TUI Selector) nil (Primary Fg)",
            va=s12_va,
            offset=s12_off,
            original=s12_orig,
            patched=s12_patched,
        ),
        PatchSite(
            domain="palette-typography",
            name="types.init -> terminal palette[+0x040] (User prompt) nil (Primary Fg)",
            va=s13_va,
            offset=s13_off,
            original=s13_orig,
            patched=s13_patched,
        ),
        PatchSite(
            domain="palette-typography",
            name="render.resolveStyles -> terminal mouse selection highlight native Reverse (\\x1b[7m)",
            va=s14_va,
            offset=s14_off,
            original=lipgloss_copy_loop_orig(s14_src_reg, s14_dst_reg),
            patched=fold_lipgloss_copy(s14_src_reg, s14_dst_reg, 0x08),
        ),
    )
    post_sites = (
        PatchSite(
            domain="palette-typography",
            name="render.resolveStyles -> PromptChevron (`>` in input box) native Faint (\\x1b[2m)",
            va=s16_va,
            offset=s16_off,
            original=LIPGLOSS_COPY_LOOP_X5_X4_ORIG,
            patched=fold_lipgloss_copy_x5_x4(0x20),
        ),
        PatchSite(
            domain="palette-typography",
            name=f"{gs_name} -> inline `code` check uses palette[+0x0d0] (ANSI 3)",
            va=s17_va,
            offset=s17_off,
            original=s17_orig,
            patched=s17_patched,
        ),
        PatchSite(
            domain="palette-typography",
            name=f"{gs_name} -> inline `code` color uses palette[+0x0d0] (ANSI 3)",
            va=s18_va,
            offset=s18_off,
            original=s18_orig,
            patched=s18_patched,
        ),
        PatchSite(
            domain="palette-typography",
            name="render.resolveStyles -> Styles[+0x0288] (ToolName `Bash`/`Edit`/`Read`) colorless Bold",
            va=s19_va,
            offset=s19_off,
            original=s19_orig,
            patched=s19_patched,
        ),
        PatchSite(
            domain="palette-typography",
            name="render.resolveStyles -> Styles[+0x0510] (ToolArgs `(xxx)` & CoT header) native Faint (\\x1b[2m)",
            va=s20_va,
            offset=s20_off,
            original=LIPGLOSS_COPY_LOOP_X5_X4_ORIG,
            patched=fold_lipgloss_copy_x5_x4(0x20),
        ),
        PatchSite(
            domain="palette-typography",
            name="render.resolveStyles -> Styles[+0x0000] (UserPrompt) Regular + adaptive 256-color bg",
            va=s21_va,
            offset=s21_off,
            original=s21_orig,
            patched=s21_patched,
        ),
        PatchSite(
            domain="palette-typography",
            name="render.renderUserPrompt -> dimmed Faint `> ` chevron (\\x1b[2m> \\x1b[22m)",
            va=s22_va,
            offset=s22_off,
            original=s22_orig,
            patched=s22_patched,
        ),
        PatchSite(
            domain="palette-typography",
            name="render.renderUserPrompt -> full-width background bar (s.props=0x2800, s.width=termWidth)",
            va=s24_va,
            offset=s24_off,
            original=s24_orig,
            patched=s24_patched,
        ),
        PatchSite(
            domain="palette-typography",
            name="render.renderUserPrompt -> omit `───` horizontal rule above user prompt",
            va=s25_va,
            offset=s25_off,
            original=s25_orig,
            patched=s25_patched,
        ),
        PatchSite(
            domain="palette-typography",
            name="render.StickyPrompt -> dimmed Faint `> ` chevron (\\x1b[2m> \\x1b[22m)",
            va=s26_va,
            offset=s26_off,
            original=s26_orig,
            patched=s26_patched,
        ),
        PatchSite(
            domain="palette-typography",
            name="render.StickyPrompt -> skip `───` horizontal rule construction",
            va=s27_va,
            offset=s27_off,
            original=s27_orig,
            patched=s27_patched,
        ),
        PatchSite(
            domain="palette-typography",
            name="render.StickyPrompt -> full-width background bar (s.props=0x2800, s.width=termWidth)",
            va=s28_va,
            offset=s28_off,
            original=s28_orig,
            patched=s28_patched,
        ),
        PatchSite(
            domain="palette-typography",
            name="render.StickyPrompt -> skip `───` rule styling",
            va=s29_va,
            offset=s29_off,
            original=s29_orig,
            patched=s29_patched,
        ),
        PatchSite(
            domain="palette-typography",
            name="render.StickyPrompt -> return 1-line sticky header slice (len=1)",
            va=s30_va,
            offset=s30_off,
            original=s30_orig,
            patched=s30_patched,
        ),
        PatchSite(
            domain="palette-typography",
            name="model.(*ConversationModel).pinHeader -> 1-line sticky header height",
            va=s31_va,
            offset=s31_off,
            original=bytes.fromhex("420800d1"),
            patched=bytes.fromhex("420400d1"),
        ),
        PatchSite(
            domain="palette-typography",
            name="model.(*ConversationModel).stickyPromptItem -> 1-line sticky header threshold",
            va=s32_va,
            offset=s32_off,
            original=bytes.fromhex("23080091"),
            patched=bytes.fromhex("23040091"),
        ),
        PatchSite(
            domain="palette-typography",
            name="model.(*ConversationModel).stickyPromptAt -> 1-line sticky header click hit-test",
            va=s33_va,
            offset=s33_off,
            original=bytes.fromhex("3f0800f1"),
            patched=bytes.fromhex("3f0400f1"),
        ),
        PatchSite(
            domain="palette-typography",
            name="store.(*Manager).SetTerminalBackground -> live Dark(237)/Light(254) user bar + RerenderAll",
            va=s34_va,
            offset=s34_off,
            original=s34_orig,
            patched=s34_patched,
        ),
    )
    return pre_sites, post_sites, nl3_va, sticky_cave


def _resolve_elbow_sites(
    data: bytes | bytearray, bounds: tuple[int, int], styles: int, style: int, label: str
) -> list[PatchSite]:
    """Every `⎿` elbow in `bounds` copies Styles[+0x0000] (sp + `styles`); make it copy sp + `style` instead."""
    loads = [
        o
        for o in range(bounds[0], bounds[1] - 8, 4)
        if struct.unpack_from("<I", data, o)[0] & 0x9F000000 == 0x90000000
        and (t := decode_adrp_add(data, o) - VM_BASE) >= 0
        and data[t : t + len(COMMAND_ELBOW)] == COMMAND_ELBOW
    ]
    if not loads:
        raise RuntimeError(f"{label}: no `⎿` elbow found")
    sites = []
    for occurrence, load in enumerate(loads, 1):
        loop = next((o for o in range(load, load + 64, 4) if struct.unpack_from("<I", data, o)[0] == COPY_STYLE), None)
        src = _copy_source(data, loop) if loop else None
        if src is None:
            raise RuntimeError(f"{label}: no style copy follows the elbow at {hex(VM_BASE + load)}")
        off, size, rd, _ = src
        sites.append(
            PatchSite(
                "palette-typography",
                f"{label} -> `⎿` elbow in the reply's faint style, not the user bar's"
                + (f" [{occurrence}]" if occurrence > 1 else ""),
                VM_BASE + off,
                off,
                _encode_sp_add(size, rd, styles),
                _encode_sp_add(size, rd, style),
            )
        )
    return sites


def _reply_style_before(data: bytes | bytearray, bounds: tuple[int, int], styles: int) -> int:
    """renderCommandOutput renders the reply text, then its elbow: the style copied just before the elbow."""
    elbow = next(
        o
        for o in range(bounds[0], bounds[1] - 8, 4)
        if struct.unpack_from("<I", data, o)[0] & 0x9F000000 == 0x90000000
        and (t := decode_adrp_add(data, o) - VM_BASE) >= 0
        and data[t : t + len(COMMAND_ELBOW)] == COMMAND_ELBOW
    )
    loop = next((o for o in range(elbow - 4, elbow - 96, -4) if struct.unpack_from("<I", data, o)[0] == COPY_STYLE), None)
    src = _copy_source(data, loop) if loop else None
    if src is None or src[3] in (styles,):
        raise RuntimeError("renderCommandOutput: no reply style rendered before the elbow")
    return src[3]


def _resolve_command_elbow_sites(data: bytes | bytearray, funcs: dict[str, tuple[int, int]]) -> tuple[PatchSite, ...]:
    """Sites #48a-#48d: the elbows under a command's output or an alert match the reply, not the user bar."""
    copy_styles = _copy_styles_insn(data, funcs["resolveStyles"])
    rco, rsl, rol = funcs["renderCommandOutput"], funcs["renderStyledLines"], funcs["renderOutputLines"]
    rco_styles = _styles_in_frame(data, rco, copy_styles)
    rsl_styles, rol_styles = _styles_param(data, rco, rsl, copy_styles), _styles_param(data, rco, rol, copy_styles)
    rol_line = _frame_size(data, rol) + 8
    if not any(
        struct.unpack_from("<I", data, o)[0] == COPY_STYLE and (src := _copy_source(data, o)) and src[3] == rol_line
        for o in range(rol[0], rol[1], 4)
    ):
        raise RuntimeError("renderOutputLines no longer renders with its first Style argument")
    return (
        *_resolve_elbow_sites(data, rco, rco_styles, _reply_style_before(data, rco, rco_styles), "render.renderCommandOutput"),
        *_resolve_elbow_sites(data, rsl, rsl_styles, rsl_styles + STYLES_ELBOW, "render.renderStyledLines"),
        *_resolve_elbow_sites(data, rol, rol_styles, rol_line, "render.renderOutputLines"),
    )


def _find_mode_string_load(
    data: bytes | bytearray, func_bounds: tuple[int, int], suffix: bytes, label: str
) -> tuple[int, int]:
    """Return (offset of the `adrp+add` loading `ESC[?1004<suffix>` or its 2031 form, offset of the string)."""
    start, end = func_bounds
    wanted = (b"\x1b[?" + FOCUS_MODE + suffix, b"\x1b[?" + COLOR_SCHEME_MODE + suffix)
    loads = []
    for off in range(start, end - 8, 4):
        w0, w1 = struct.unpack_from("<II", data, off)
        if w0 & 0x9F000000 == 0x90000000 and w1 & 0xFF800000 == 0x91000000:
            target = decode_adrp_add(data, off) - VM_BASE
            if 0 <= target < len(data) and bytes(data[target : target + 8]) in wanted:
                loads.append((off, target))
    if len(loads) != 1:
        raise RuntimeError(f"{label}: expected one load of the focus mode string, found {len(loads)}")
    return loads[0]


def _resolve_mode_guard(
    data: bytes | bytearray, func_bounds: tuple[int, int], suffix: bytes, label: str
) -> tuple[PatchSite, int]:
    """In the renderer's start or close, the `tbz wN, #0` (ReportFocus) that skips the mode write; returns the string."""
    load_off, str_off = _find_mode_string_load(data, func_bounds, suffix, label)
    guard = next(
        (
            o
            for o in range(load_off - 4, load_off - 28, -4)
            if struct.unpack_from("<I", data, o)[0] & 0xFFF80000 == 0x36000000 or bytes(data[o : o + 4]) == NOP
        ),
        None,
    )
    if guard is None:
        raise RuntimeError(f"{label}: no `tbz wN, #0` guarding the focus mode write")
    guard_orig = bytes(data[guard : guard + 4]) if bytes(data[guard : guard + 4]) != NOP else None
    mode = "enable" if suffix == b"h" else "disable"
    return PatchSite("color-scheme", f"{label} -> always {mode} the reporting mode", VM_BASE + guard, guard, guard_orig, NOP), str_off


def _resolve_first_frame_guard(data: bytes | bytearray, func_bounds: tuple[int, int]) -> PatchSite:
    """In flush, `tbnz wN, #0, <enable>` (view.ReportFocus) on the first frame: always take it."""
    label = "tea.(*cursedRenderer).flush"
    load_off, _ = _find_mode_string_load(data, func_bounds, b"h", label)
    enable_block = load_off - 8
    start, end = func_bounds

    def is_guard(off: int) -> bool:
        word = struct.unpack_from("<I", data, off)[0]
        return (word & 0xFFF80000 == 0x37000000 or word >> 26 == 0x05) and branch_target(word, off) == enable_block

    guards = [o for o in range(start, end, 4) if is_guard(o)]
    if len(guards) != 1:
        raise RuntimeError(f"{label}: expected one `tbnz wN, #0` into the focus enable block, found {len(guards)}")
    guard = guards[0]
    orig = bytes(data[guard : guard + 4])
    return PatchSite(
        "color-scheme",
        f"{label} -> enable the reporting mode on the first frame",
        VM_BASE + guard,
        guard,
        orig if struct.unpack_from("<I", orig)[0] >> 26 != 0x05 else None,
        encode_b(VM_BASE + guard, VM_BASE + enable_block),
    )


def _resolve_color_scheme_sites(
    data: bytes | bytearray, funcs: dict[str, tuple[int, int]], cave: tuple[int, int]
) -> tuple[PatchSite, ...]:
    """Sites #41-#47: enable DEC mode 2031 and answer each light/dark notification with an OSC 11 query."""
    s41, set_off = _resolve_mode_guard(data, funcs["rendererStart"], b"h", "tea.(*cursedRenderer).start")
    s42, reset_off = _resolve_mode_guard(data, funcs["rendererClose"], b"l", "tea.(*cursedRenderer).close")
    s43 = _resolve_first_frame_guard(data, funcs["rendererFlush"])
    s44, s45 = (
        PatchSite(
            "color-scheme",
            f"ansi focus mode string -> DEC 2031 ({name})",
            VM_BASE + off,
            off,
            b"\x1b[?" + FOCUS_MODE + suffix,
            b"\x1b[?" + COLOR_SCHEME_MODE + suffix,
        )
        for name, off, suffix in (("enable", set_off, b"h"), ("disable", reset_off, b"l"))
    )

    rbc = funcs["RequestBackgroundColor"][0]
    add_x0, add_x1 = struct.unpack_from("<I", data, rbc + 4)[0], struct.unpack_from("<I", data, rbc + 12)[0]
    if add_x0 & 0x1F != 0 or add_x1 & 0x1F != 1:
        raise RuntimeError("tea.RequestBackgroundColor no longer returns (x0 = type, x1 = &zerobase)")
    bg_msg_va, zerobase_va = decode_adrp_add(data, rbc), decode_adrp_add(data, rbc + 8)
    go_type = _section_file_bounds(data, "__DATA_CONST", "__go_type")
    bg_name = b"*tea.backgroundColorMsg"
    bg_rec = [i - 2 for i in _find_all(data, bg_name, go_type) if data[i - 1] == len(bg_name)]
    if len(bg_rec) != 1:
        raise RuntimeError("tea.backgroundColorMsg type name not found")
    types_base = bg_rec[0] - struct.unpack_from("<i", data, bg_msg_va - VM_BASE + 40)[0]
    dark_va = VM_BASE + go_type_descriptor(data, "*uv.DarkColorSchemeEvent", types_base)
    light_va = VM_BASE + go_type_descriptor(data, "*uv.LightColorSchemeEvent", types_base)

    t_start, _ = funcs["translateInputEvent"]
    cbz = next(
        (o for o in range(t_start, t_start + 64, 4) if struct.unpack_from("<I", data, o)[0] & 0xFF00001F == 0xB4000001),
        None,
    )
    if cbz is None:
        raise RuntimeError("translateInputEvent: leading `cbz x1, <default>` not found")
    default = branch_target(struct.unpack_from("<I", data, cbz)[0], cbz)
    epilogue = default + 8
    if bytes(data[default + 4 : default + 8]) != bytes.fromhex("e10302aa"):  # mov x1, x2
        raise RuntimeError("translateInputEvent: default no longer returns the event unchanged")

    cave_off = cave[0]
    cave_va, default_va, epi_va = VM_BASE + cave_off, VM_BASE + default, VM_BASE + epilogue
    hit = cave_va + 0x2C
    cave_code = (
        encode_adrp_add(cave_va, dark_va, 3)
        + bytes.fromhex("3f0003eb")  # cmp x1, x3
        + encode_b_eq(cave_va + 0x0C, hit)
        + encode_adrp_add(cave_va + 0x10, light_va, 3)
        + bytes.fromhex("3f0003eb")
        + encode_b_eq(cave_va + 0x1C, hit)
        + bytes.fromhex("e00301aae10302aa")  # mov x0, x1; mov x1, x2: return e
        + encode_b(cave_va + 0x28, epi_va)
        + encode_adrp_add(hit, bg_msg_va, 0)  # return backgroundColorMsg{}
        + encode_adrp_add(hit + 8, zerobase_va, 1)
        + encode_b(hit + 0x10, epi_va)
    )
    if len(cave_code) > cave[1] - cave[0]:
        raise RuntimeError(f"Color-scheme cave needs {len(cave_code)}B, the dead span holds {cave[1] - cave[0]}B")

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
            default,
            bytes.fromhex("e00301aa"),
            encode_b(default_va, cave_va),
        ),
        PatchSite(
            "color-scheme",
            "render.StickyPrompt dead span (Site #29) -> color-scheme event matcher",
            cave_va,
            cave_off,
            bytes(data[cave_off : cave_off + len(cave_code)]),
            cave_code,
        ),
    )


def _resolve_code_theme_sites(
    data: bytes | bytearray, funcs: dict[str, tuple[int, int]]
) -> tuple[PatchSite, ...]:
    """Sites #58a-#58f: flicker-free dark comments and adaptive light-mode code syntax highlighting."""
    ro_lo, ro_hi = _section_file_bounds(data, "__TEXT", "__rodata")
    word = lambda o: struct.unpack_from("<I", data, o)[0]
    pack = lambda *ws: struct.pack(f"<{len(ws)}I", *ws)

    # 58a. chroma `native` style comment gray, off the 246/247 tie.
    start = data.find(b'<style name="native">', ro_lo, ro_hi)
    end = data.find(b"</style>", start, ro_hi) if start >= 0 else -1
    if start < 0 or end < 0:
        raise RuntimeError("chroma's `native` style is no longer embedded")
    hits = [o for needle in CODE_COMMENT_GRAY for o in _find_all(data, needle, (start, end))]
    if len(hits) != 1:
        raise RuntimeError(f"`native` style: expected one comment entry at #999999, found {len(hits)}")
    s58a_off = hits[0]
    stock, patched = CODE_COMMENT_GRAY
    s58a = PatchSite(
        "code-theme",
        "chroma `native` style -> comments #979797, nearest 246 alone (no 246/247 coin flip)",
        VM_BASE + s58a_off,
        s58a_off,
        _recoverable(data, s58a_off, patched, stock if bytes(data[s58a_off : s58a_off + len(stock)]) == stock else patched),
        patched,
    )

    bg_byte_va = _halloween_logo_slices(data, funcs)[0][2] + 23
    bg_imm12 = bg_byte_va & 0xFFF
    github_off = data.find(b"github", ro_lo, ro_hi)
    light_off = data.find(b"light", ro_lo, ro_hi)
    if github_off < 0 or light_off < 0:
        raise RuntimeError("code-theme: `github` or `light` string missing in __rodata")
    github_va = VM_BASE + github_off
    light_va = VM_BASE + light_off

    cave_off = _code_theme_leaf_base(funcs)
    cave_va = VM_BASE + cave_off
    qh_off = funcs["quickHighlight"][0]
    qh_va = VM_BASE + qh_off
    ss_off = funcs["sharedStyles"][0]
    ss_va = VM_BASE + ss_off

    cb_leaf_off = cave_off
    hc_leaf_off = cb_leaf_off + 72
    mk_leaf_off = hc_leaf_off + 68
    mc_leaf_off = mk_leaf_off + 28
    cb_leaf_va, hc_leaf_va = VM_BASE + cb_leaf_off, VM_BASE + hc_leaf_off
    mk_leaf_va, mc_leaf_va = VM_BASE + mk_leaf_off, VM_BASE + mc_leaf_off

    # 58c. ansi.(*CodeBlockElement).Render -> `bl quick.Highlight`
    cb_bounds = funcs["codeBlockRender"]
    cb_calls = [
        o
        for o in range(cb_bounds[0] + 16, cb_bounds[1], 4)
        if branch_target(word(o), o) in (qh_off, cb_leaf_off)
        and all((word(o - 16 + i * 4) & 0xFFC003FF) == (0xF94003E0 | (6 + i)) for i in range(4))
    ]
    if len(cb_calls) != 1:
        raise RuntimeError(f"CodeBlockElement.Render: expected 1 quick.Highlight call, found {len(cb_calls)}")
    s58c_off = cb_calls[0]
    s58c_va = VM_BASE + s58c_off

    # 58d. render.HighlightCode -> `bl render.SharedStyles`
    hc_bounds = funcs["highlightCode"]
    hc_calls = [
        o
        for o in range(hc_bounds[0] + 4, hc_bounds[1], 4)
        if branch_target(word(o), o) in (ss_off, hc_leaf_off)
        and (word(o - 4) & 0xFFC07FFF) == 0xA94007E0
    ]
    if len(hc_calls) != 1:
        raise RuntimeError(f"render.HighlightCode: expected 1 SharedStyles call, found {len(hc_calls)}")
    s58d_off = hc_calls[0]
    s58d_va = VM_BASE + s58d_off

    # 58e. render.newMarkdownInputs -> `ldr xR, [xR]` (x9 through v1.5.31, x10 in v1.5.32+)
    nmi_bounds = funcs["newMarkdownInputs"]
    nmi_hits: list[tuple[int, int, int, int]] = []  # (off, reg, scratch, ldr_word)
    for o in range(nmi_bounds[0] + 16, nmi_bounds[1] - 12, 4):
        w_ldar = word(o - 16)
        if (w_ldar & 0xFFFFFC00) != 0xC8DFFC00:
            continue
        r = w_ldar & 0x1F
        if r != ((w_ldar >> 5) & 0x1F) or not (1 <= r <= 15):
            continue
        ldr_r = 0xF9400000 | (r << 5) | r
        w_adrp_next = word(o + 12)
        s = w_adrp_next & 0x1F
        if (
            word(o - 12) == (0xB5000060 | r)
            and (word(o - 8) & 0x9F00001F) == (0x90000000 | r)
            and (word(o - 4) & 0xFFC003FF) == (0x91000000 | (r << 5) | r)
            and (word(o) == ldr_r or branch_target(word(o), o) == mk_leaf_off)
            and (word(o + 4) & 0xFFC003FF) == (0xF90003E0 | r)
            and word(o + 8) == 0xD503201F
            and (w_adrp_next & 0x9F000000) == 0x90000000
            and 1 <= s <= 15
            and s != r
        ):
            nmi_hits.append((o, r, s, ldr_r))
    if len(nmi_hits) != 1:
        raise RuntimeError(f"render.newMarkdownInputs: expected 1 themeGen load, found {len(nmi_hits)}")
    s58e_off, nmi_reg, nmi_scratch, nmi_ldr = nmi_hits[0]
    s58e_va = VM_BASE + s58e_off

    # 58f. render.(*markdownCache).render -> `ldr xR, [xR]` (x14 through v1.5.31, x15 in v1.5.32+)
    mcr_bounds = funcs["markdownCacheRender"]
    mcr_hits: list[tuple[int, int, int, int]] = []  # (off, reg, cmp_reg, ldr_word)
    for o in range(mcr_bounds[0] + 36, mcr_bounds[1] - 8, 4):
        w_ldar = word(o - 20)
        if (w_ldar & 0xFFFFFC00) != 0xC8DFFC00:
            continue
        r = w_ldar & 0x1F
        if r != ((w_ldar >> 5) & 0x1F) or not (4 <= r <= 17):
            continue
        w_cmp_ldr = word(o - 4)
        if (w_cmp_ldr & 0xFFC003E0) != 0xF94003E0:
            continue
        cmp_reg = w_cmp_ldr & 0x1F
        if not (4 <= cmp_reg <= 17) or cmp_reg == r:
            continue
        ldr_r = 0xF9400000 | (r << 5) | r
        if (
            (word(o - 36) & 0xFFFFFC1F) == 0xD63F0000  # blr xFn -> x4..x15 caller-saved
            and (word(o - 32) & 0xFF00001F) == 0xB5000002  # cbnz x2, ...
            and (word(o - 28) & 0x9F00001F) == (0x90000000 | r)
            and (word(o - 24) & 0xFFC003FF) == (0x91000000 | (r << 5) | r)
            and word(o - 16) == (0xB5000060 | r)
            and (word(o - 12) & 0x9F00001F) == (0x90000000 | r)
            and (word(o - 8) & 0xFFC003FF) == (0x91000000 | (r << 5) | r)
            and (word(o) == ldr_r or branch_target(word(o), o) == mc_leaf_off)
            and word(o + 4) == (0xEB00001F | (cmp_reg << 16) | (r << 5))
            and (word(o + 8) & 0xFF00001F) == 0x54000001
        ):
            mcr_hits.append((o, r, cmp_reg, ldr_r))
    if len(mcr_hits) != 1:
        raise RuntimeError(f"markdownCache.render: expected 1 themeGen check load, found {len(mcr_hits)}")
    s58f_off, mcr_reg, mcr_cmp_reg, mcr_ldr = mcr_hits[0]
    s58f_va = VM_BASE + s58f_off
    mc_scratch = next(reg for reg in (12, 11, 10, 9, 8) if reg not in (mcr_reg, mcr_cmp_reg))

    bne = lambda insns: 0x54000001 | ((insns & 0x7FFFF) << 5)
    ldrb = lambda rt, rn, imm12: 0x39400000 | (imm12 << 10) | (rn << 5) | rt

    cb_leaf = (
        pack(0xF100193F, bne(16))
        + encode_adrp(cb_leaf_va + 8, bg_byte_va, 10)
        + pack(
            ldrb(10, 10, bg_imm12),
            0x7103F95F,
            bne(12),
            0xB940010A,
            0x528C2DCB,
            0x72AD2E8B,
            0x6B0B015F,
            bne(7),
            0x7940090A,
            0x528CAECB,
            0x6B0B015F,
            bne(3),
        )
        + encode_adrp_add(cb_leaf_va + 60, github_va, 8)
        + encode_b(cb_leaf_va + 68, qh_va)
    )

    hc_leaf = (
        pack(0xF100203F, bne(15))
        + encode_adrp(hc_leaf_va + 8, bg_byte_va, 10)
        + pack(
            ldrb(10, 10, bg_imm12),
            0x7103F95F,
            bne(11),
            0xF940000A,
            0xD28CAE8B,
            0xF2ADAE4B,
            0xF2CDCD2B,
            0xF2ED8C2B,
            0xEB0B015F,
            bne(4),
        )
        + encode_adrp_add(hc_leaf_va + 52, light_va, 0)
        + pack(0xD28000A1)
        + encode_b(hc_leaf_va + 64, ss_va)
    )

    mk_leaf = (
        pack(nmi_ldr)
        + encode_adrp(mk_leaf_va + 4, bg_byte_va, nmi_scratch)
        + pack(
            ldrb(nmi_scratch, nmi_scratch, bg_imm12),
            0x7103F81F | (nmi_scratch << 5),
            0x9A9F17E0 | nmi_scratch,
            0xCA00FC00 | (nmi_scratch << 16) | (nmi_reg << 5) | nmi_reg,
        )
        + encode_b(mk_leaf_va + 24, s58e_va + 4)
    )

    mc_leaf = (
        pack(mcr_ldr)
        + encode_adrp(mc_leaf_va + 4, bg_byte_va, mc_scratch)
        + pack(
            ldrb(mc_scratch, mc_scratch, bg_imm12),
            0x7103F81F | (mc_scratch << 5),
            0x9A9F17E0 | mc_scratch,
            0xCA00FC00 | (mc_scratch << 16) | (mcr_reg << 5) | mcr_reg,
        )
        + encode_b(mc_leaf_va + 24, s58f_va + 4)
    )

    cave_code = cb_leaf + hc_leaf + mk_leaf + mc_leaf
    if len(cave_code) != 196 or len(cave_code) > CODE_THEME_LEAF_ROOM:
        raise RuntimeError(f"code-theme leaves size mismatch ({len(cave_code)}B > {CODE_THEME_LEAF_ROOM}B)")

    return (
        s58a,
        PatchSite(
            "code-theme",
            "halloween.renderLogoWith -> adaptive light/dark code-theme & markdown-cache leaves",
            cave_va,
            cave_off,
            _recoverable(data, cave_off, cave_code),
            cave_code,
        ),
        PatchSite(
            "code-theme",
            "ansi.(*CodeBlockElement).Render -> adaptive `github` Chroma theme on light terminals",
            s58c_va,
            s58c_off,
            encode_bl(s58c_va, qh_va),
            encode_bl(s58c_va, cb_leaf_va),
        ),
        PatchSite(
            "code-theme",
            "render.HighlightCode -> adaptive `light` (`github`) code preview on light terminals",
            s58d_va,
            s58d_off,
            encode_bl(s58d_va, ss_va),
            encode_bl(s58d_va, hc_leaf_va),
        ),
        PatchSite(
            "code-theme",
            "render.newMarkdownInputs -> include light/dark polarity in markdownCache key",
            s58e_va,
            s58e_off,
            pack(nmi_ldr),
            encode_b(s58e_va, mk_leaf_va),
        ),
        PatchSite(
            "code-theme",
            "render.(*markdownCache).render -> verify light/dark polarity before caching markdown",
            s58f_va,
            s58f_off,
            pack(mcr_ldr),
            encode_b(s58f_va, mc_leaf_va),
        ),
    )
