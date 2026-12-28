"""Interactive TUI context-window selector (`256K` / `375K` / `512K` / `700K`) in `/model` and `/context`.

Upstream removed the `/model` Tab context-window picker in v1.5.15 in favor of a launch-time
`AGY_CLI_AUTO_COMPACT_OVERRIDE` environment variable. This group restores live interactive
switching across four presets (`256K`, `375K`, `512K`, `700K`) with zero added Go calls:

- `/model` (`SelectorModel.Update` + `model.overrideNote`): `Tab` cycles forward and `Shift+Tab`
  cycles backward on standard model rows (leaving Orchestrator and multi-variant rows untouched).
  The `Context` row renders `256K  375K  [512K]  700K  (Tab)` with the active tier bracketed.
- `/context` (`ContextModel.Update` + `ContextModel.footer`): `Tab` / `→` cycles forward and `←`
  cycles backward, redrawing `Auto-compact at ... tokens`, percentages, and the token grid live.
- Live backend propagation (`ServerBackend.ContextWindow` + `AutoCompactOverrideSpec`): both
  read the shared `ctx_choice` byte (`logo_hdr + 22`) so changes take effect on the very next
  API turn even if the user closes `/model` or `/context` with `Esc`.
"""

from __future__ import annotations

import struct

from .asm import (
    VM_BASE,
    PatchSite,
    _adrp_add_at,
    _calls_to,
    _recoverable,
    _sp_slot,
    branch_target,
    encode_adr,
    encode_adrp_add,
    encode_b,
    encode_b_cond,
)
from .caves import (
    CTX_UI_DATA_ROOM,
    CTX_UI_LEAF_ROOM,
    _ctx_state_vas,
    _ctx_ui_data_base,
    _ctx_ui_leaf_base,
)

_PRESETS: tuple[bytes, ...] = (b"256K", b"375K", b"512K", b"700K")
_BAR_STRS: tuple[bytes, ...] = (
    b"[256K]  375K  512K  700K  (Tab)",
    b"256K  [375K]  512K  700K  (Tab)",
    b"256K  375K  [512K]  700K  (Tab)",
    b"256K  375K  512K  [700K]  (Tab)",
)
_BAR_LEN = 31
_BAR_STRIDE = 32
_STOCK_FOOTER = b"Related: /artifact \xc2\xb7 /skill \xc2\xb7 /rewind"
_PATCHED_FOOTER = b"Tab/\xe2\x86\x90/\xe2\x86\x92 window \xc2\xb7 /artifact \xc2\xb7 /skill"


def _resolve_context_window_ui_sites(
    data: bytes | bytearray, funcs: dict[str, tuple[int, int]]
) -> tuple[PatchSite, ...]:
    """Wire interactive 256K/375K/512K/700K switching into `/model`, `/context`, and `ServerBackend`."""
    word = lambda o: struct.unpack_from("<I", data, o)[0]
    pack = lambda *ws: struct.pack(f"<{len(ws)}I", *ws)
    movz_w = lambda rd, imm: 0x52800000 | (imm << 5) | rd
    movz_x = lambda rd, imm: 0xD2800000 | (imm << 5) | rd
    movk_x = lambda rd, imm, sh: 0xF2800000 | ((sh // 16) << 21) | (imm << 5) | rd
    cbz_w = lambda rt, pc, dst: 0x34000000 | ((((dst - pc) // 4) & 0x7FFFF) << 5) | rt
    cbnz_w = lambda rt, pc, dst: 0x35000000 | ((((dst - pc) // 4) & 0x7FFFF) << 5) | rt
    tbnz_63 = lambda rt, pc, dst: 0xB7F80000 | ((((dst - pc) // 4) & 0x3FFF) << 5) | rt

    env_seed_va, _ = _ctx_state_vas(data, funcs)

    # 1. Read-only strings in `halloween.paint` (`CTX_UI_DATA_ROOM = 224B`).
    data_off = _ctx_ui_data_base(funcs)
    data_va = VM_BASE + data_off
    bar_strs_va = data_va
    data_blob = bytearray()
    for s in _BAR_STRS:
        assert len(s) == _BAR_LEN
        data_blob.extend(s.ljust(_BAR_STRIDE, b"\x00"))
    presets_va = data_va + len(data_blob)
    data_blob.extend(b"".join(_PRESETS))
    footer_va = data_va + len(data_blob)
    data_blob.extend(_PATCHED_FOOTER)
    if len(data_blob) > CTX_UI_DATA_ROOM:
        raise RuntimeError(f"context-window-ui strings ({len(data_blob)}B) exceed {CTX_UI_DATA_ROOM}B")
    data_bytes = bytes(data_blob).ljust(CTX_UI_DATA_ROOM, b"\x00")

    leaf_off = _ctx_ui_leaf_base(funcs)
    leaf_va = VM_BASE + leaf_off

    # 2. Locate hook sites in SelectorModel.Update (Tab & Shift+Tab), ContextModel.Update,
    #    ContextModel.footer, model.overrideNote, and ServerBackend.ContextWindow.
    su = funcs["selectorUpdate"]

    # 2a. SelectorModel.Update -> Shift+Tab non-orchestrator exit (`0x1048fe730`).
    st_checks = [
        o
        for o in range(su[0], su[1] - 0x40, 4)
        if struct.unpack_from("<IIII", data, o) == (0xD28D0E65, 0xF2ACCD25, 0xF2C56E85, 0xF2EC2E85)
    ]
    if len(st_checks) != 1:
        raise RuntimeError(f"SelectorModel.Update: expected 1 'shift+tab' check, found {len(st_checks)}")
    st_start = st_checks[0]
    st_targets = [
        branch_target(word(o), o)
        for o in range(st_start, min(su[1], st_start + 0x100), 4)
        if (word(o) & 0xFFF8001F) == 0xB7F80005  # tbnz x5, #63, target (empty rows)
    ]
    st_cbz = [
        branch_target(word(o), o)
        for o in range(st_start, min(su[1], st_start + 0x100), 4)
        if (word(o) & 0xFF00001F) == 0xB4000001  # cbz x1, target (non-orchestrator row)
    ]
    shared_st = [t for t in st_targets if t is not None and t in st_cbz]
    if len(shared_st) != 1:
        raise RuntimeError(f"SelectorModel.Update: expected 1 shared Shift+Tab no-op exit, found {shared_st}")
    st_hook_off = shared_st[0]

    # 2b. SelectorModel.Update -> KeyTab single-variant/non-orchestrator exit (`0x1048feb9c`).
    kt_checks = [
        o
        for o in range(su[0], su[1] - 0x40, 4)
        if word(o) == 0xD28CA967 and word(o + 4) == 0xF2AA8F27  # "KeyT"
        and any(word(k) == 0xD28C4C27 for k in range(o + 8, min(su[1], o + 32), 4))  # "ab"
    ]
    if len(kt_checks) != 1:
        raise RuntimeError(f"SelectorModel.Update: expected 1 'KeyTab' check, found {len(kt_checks)}")
    kt_start = kt_checks[0]
    kt_noop_hits = [
        branch_target(word(o + 4), o + 4)
        for o in range(kt_start, min(su[1] - 8, kt_start + 0x120), 4)
        if (word(o) & 0xFFFFFC1F) == 0xF100041F  # cmp xR, #1 (variant count <= 1)
        and (word(o + 4) & 0xFF00001F) == 0x5400000D  # b.le noop_exit
    ]
    if len(kt_noop_hits) != 1 or kt_noop_hits[0] is None:
        raise RuntimeError(f"SelectorModel.Update: expected 1 KeyTab variant<=1 no-op exit, found {kt_noop_hits}")
    tab_hook_off = kt_noop_hits[0]
    tab_join_off = branch_target(word(tab_hook_off + 4), tab_hook_off + 4)
    if tab_join_off is None or (word(tab_hook_off + 4) >> 26) != 0x05:
        raise RuntimeError("SelectorModel.Update: expected `b join` right after KeyTab no-op exit")

    # 2c. ContextModel.Update -> after `(*scrollPanel).handleScroll` (`0x104840098`).
    cu = funcs["contextUpdate"]
    hs_calls = _calls_to(data, cu, funcs["scrollPanelHandleScroll"][0])
    if len(hs_calls) != 1:
        raise RuntimeError(f"ContextModel.Update: expected 1 handleScroll call, found {len(hs_calls)}")
    ctx_hook_off = hs_calls[0] + 8
    if (
        (word(hs_calls[0] + 4) & 0xFFF8001F) != 0x37000000  # tbnz w0, #0, scroll_ret
        or word(ctx_hook_off + 4) != 0xF10024FF  # cmp x7, #9 ("KeyEscape")
        or (word(ctx_hook_off + 8) & 0xFF00001F) != 0x54000001  # b.ne noop_ret
    ):
        raise RuntimeError("ContextModel.Update: unexpected KeyEscape check after handleScroll")
    ctx_noop_ret_off = branch_target(word(ctx_hook_off + 8), ctx_hook_off + 8)
    ptr_slot = _sp_slot(word(ctx_hook_off + 12), 0xF94003E0)
    if ctx_noop_ret_off is None or ptr_slot is None or ptr_slot[0] != 7 or ptr_slot[1] < 8:
        raise RuntimeError("ContextModel.Update: unexpected action ptr load after KeyEscape check")
    ctx_act_ptr_slot = ptr_slot[1]
    ctx_act_len_slot = ctx_act_ptr_slot - 8
    orig_ctx_ldr = 0xF94003E7 | ((ctx_act_len_slot // 8) << 10)  # ldr x7, [sp, #act_len_slot]

    # 2d. ContextModel.footer -> replace footer text with window-key hint.
    cf = funcs["contextFooter"]
    footer_hits = []
    for o in range(cf[0], cf[1] - 12, 4):
        va = _adrp_add_at(data, o, 1)
        if va is None:
            continue
        if va == footer_va and word(o + 8) == movz_x(2, len(_PATCHED_FOOTER)):
            footer_hits.append(o)
        elif (
            word(o + 8) == movz_x(2, len(_STOCK_FOOTER))
            and 0 <= va - VM_BASE <= len(data) - len(_STOCK_FOOTER)
            and bytes(data[va - VM_BASE : va - VM_BASE + len(_STOCK_FOOTER)]) == _STOCK_FOOTER
        ):
            footer_hits.append(o)
    if len(footer_hits) != 1:
        raise RuntimeError(f"ContextModel.footer: expected 1 footer string load, found {len(footer_hits)}")
    footer_hook_off = footer_hits[0]

    # 2e. model.overrideNote -> return segmented preset bar after AutoCompactOverrideSpec.
    on = funcs["overrideNote"]
    ac_calls = _calls_to(data, on, funcs["autoCompactOverrideSpec"][0])
    if len(ac_calls) != 1:
        raise RuntimeError(f"model.overrideNote: expected 1 AutoCompactOverrideSpec call, found {len(ac_calls)}")
    note_hook_off = ac_calls[0] + 4
    epilogue_hits = [
        o
        for o in range(note_hook_off + 8, on[1] - 8, 4)
        if word(o) == 0xF85F83FD  # ldur x29, [sp, #-8]
        and (word(o + 4) & 0xFFE00FFF) == 0xF84007FE  # ldr x30, [sp], #frame
        and word(o + 8) == 0xD65F03C0  # ret
    ]
    if len(epilogue_hits) != 1:
        raise RuntimeError(f"model.overrideNote: expected 1 epilogue, found {len(epilogue_hits)}")
    note_epilogue_off = epilogue_hits[0]

    # 2f. backend.(*ServerBackend).ContextWindow -> honor live ctx_choice on every turn.
    sb = funcs["serverBackendContextWindow"]
    sb_ret_hits = [
        o
        for o in range(sb[0], sb[1] - 12, 4)
        if word(o + 4) == 0xF85F83FD  # ldur x29, [sp, #-8]
        and (word(o + 8) & 0xFFE00FFF) == 0xF84007FE  # ldr x30, [sp], #frame
        and word(o + 12) == 0xD65F03C0  # ret
        and word(o - 4) == 0xD63F0000  # blr x0 (defer unlock right before normal return)
    ]
    if len(sb_ret_hits) != 1:
        raise RuntimeError(f"ServerBackend.ContextWindow: expected 1 normal return block, found {len(sb_ret_hits)}")
    sb_hook_off = sb_ret_hits[0]

    # Recover displaced instructions cleanly on both stock and already-patched binaries.
    # On stock binaries we read directly from the hook sites; on already-patched binaries we read
    # the displaced word back from the leaf cave (and validate its opcode shape!).
    is_st_patched = (word(st_hook_off) >> 26) == 0x05 and leaf_off <= (branch_target(word(st_hook_off), st_hook_off) or -1) < leaf_off + CTX_UI_LEAF_ROOM
    is_note_patched = (word(note_hook_off) >> 26) == 0x05 and leaf_off <= (branch_target(word(note_hook_off), note_hook_off) or -1) < leaf_off + CTX_UI_LEAF_ROOM
    is_sb_patched = (word(sb_hook_off) >> 26) == 0x05 and leaf_off <= (branch_target(word(sb_hook_off), sb_hook_off) or -1) < leaf_off + CTX_UI_LEAF_ROOM

    if not is_st_patched:
        orig_st_insn = word(st_hook_off)
    else:
        t = branch_target(word(st_hook_off), st_hook_off)
        assert t is not None
        orig_st_insn = word(t + 16)
    if (orig_st_insn & 0xFFC003FF) != 0x914003E1:  # add x1, sp, #page, lsl #12
        raise RuntimeError(f"SelectorModel.Update: unexpected Shift+Tab displaced insn {hex(orig_st_insn)}")

    if not is_note_patched:
        orig_note_insn = word(note_hook_off)
    else:
        t = branch_target(word(note_hook_off), note_hook_off)
        assert t is not None
        # `stock_note` sits 56B into leaf_override_note
        orig_note_insn = word(t + 56)
    note_spill = _sp_slot(orig_note_insn, 0xF90003E0)
    if note_spill is None or note_spill[0] != 0:
        raise RuntimeError(f"model.overrideNote: unexpected displaced spill insn {hex(orig_note_insn)}")

    if not is_sb_patched:
        orig_sb_insn = word(sb_hook_off)
    else:
        t = branch_target(word(sb_hook_off), sb_hook_off)
        assert t is not None
        orig_sb_insn = word(t)
    if (orig_sb_insn & 0xFFC07FFF) != 0xA94007E0:  # ldp x0, x1, [sp, #imm]
        raise RuntimeError(f"ServerBackend.ContextWindow: unexpected displaced load {hex(orig_sb_insn)}")

    # 3. Assemble the 6 zero-call leaves in `halloween.renderLogoWith` (`CTX_UI_LEAF_ROOM = 416B`).
    code = bytearray()
    cur_va = lambda: leaf_va + len(code)

    # Leaf A: `cycle_preset` (input: w14 = +1 forward or +3 backward; link in x15; clobbers x12, x13)
    cycle_va = cur_va()
    code += encode_adrp_add(cur_va(), env_seed_va, 12)      # +0x00: x12 = &env_seed ([x12,#1]=ctx_choice)
    code += pack(
        0x3940058D,                                         # +0x08: ldrb w13, [x12, #1]
        cbnz_w(13, cur_va() + 4, cycle_va + 28),            # +0x0c: cbnz w13, have_cur
        0x3940018D,                                         # +0x10: ldrb w13, [x12]
        cbnz_w(13, cur_va() + 12, cycle_va + 28),           # +0x14: cbnz w13, have_cur
        movz_w(13, 3),                                      # +0x18: mov w13, #3 (fallback 512K)
    )
    assert cur_va() == cycle_va + 28
    code += pack(
        0x510005AD,                                         # +0x1c: sub w13, w13, #1 (0..3)
        0x0B0E01AD,                                         # +0x20: add w13, w13, w14
        0x120005AD,                                         # +0x24: and w13, w13, #3
        0x110005AD,                                         # +0x28: add w13, w13, #1 (1..4)
        0x3900058D,                                         # +0x2c: strb w13, [x12, #1]
        0xD61F01E0,                                         # +0x30: br x15
    )

    # Leaf B: `/model` KeyTab (cycles forward, clears x2, resumes tab_join_off)
    tab_leaf_va = cur_va()
    code += pack(movz_w(14, 1))
    code += encode_adr(cur_va(), cur_va() + 8, 15)
    code += encode_b(cur_va(), cycle_va)
    code += pack(0xAA1F03E2)                                # mov x2, xzr
    code += encode_b(cur_va(), VM_BASE + tab_join_off)

    # Leaf C: `/model` Shift+Tab (cycles backward when x5 >= 0, executes orig_st_insn, resumes st_hook_off + 4)
    st_leaf_va = cur_va()
    code += pack(tbnz_63(5, cur_va(), st_leaf_va + 16))     # +0x00: tbnz x5, #63, skip
    code += pack(movz_w(14, 3))                             # +0x04: backward
    code += encode_adr(cur_va(), cur_va() + 8, 15)          # +0x08
    code += encode_b(cur_va(), cycle_va)                    # +0x0c
    assert cur_va() == st_leaf_va + 16                      # +0x10: displaced orig_st_insn (used for recovery)
    code += pack(orig_st_insn)
    code += encode_b(cur_va(), VM_BASE + st_hook_off + 4)

    # Leaf D: `/context` Tab / Right / Left handler
    ctx_leaf_va = cur_va()
    code += pack(
        orig_ctx_ldr,                                       # ldr x7, [sp, #act_len_slot]
        0xF94003EC | ((ctx_act_ptr_slot // 8) << 10),       # ldr x12, [sp, #act_ptr_slot]
    )
    # Check len == 6 ("KeyTab")
    code += pack(0xF10018FF)                                # cmp x7, #6
    b_chk_right_pos = len(code)
    code += b"BNER"
    code += pack(
        0xB940018D,                                         # ldr w13, [x12]
        movz_x(14, 0x654B),
        movk_x(14, 0x5479, 16),                             # "KeyT"
        0x6B0E01BF,                                         # cmp w13, w14
    )
    b_not_tab1_pos = len(code)
    code += b"BNT1"
    code += pack(
        0x7940098D,                                         # ldrh w13, [x12, #4]
        movz_x(14, 0x6261),                                 # "ab"
        0x6B0E01BF,                                         # cmp w13, w14
    )
    b_not_tab2_pos = len(code)
    code += b"BNT2"
    ctx_fwd_va = cur_va()
    code += pack(movz_w(14, 1))
    ctx_do_cycle_va = cur_va()
    code += encode_adr(cur_va(), cur_va() + 8, 15)
    code += encode_b(cur_va(), cycle_va)
    code += encode_b(cur_va(), VM_BASE + ctx_noop_ret_off)

    # Check len == 8 ("KeyRight")
    chk_right_va = cur_va()
    code += pack(0xF10020FF)                                # cmp x7, #8
    b_chk_left_pos = len(code)
    code += b"BNEL"
    code += pack(
        0xF940018D,                                         # ldr x13, [x12]
        movz_x(14, 0x654B),
        movk_x(14, 0x5279, 16),
        movk_x(14, 0x6769, 32),
        movk_x(14, 0x7468, 48),                             # "KeyRight"
        0xEB0E01BF,                                         # cmp x13, x14
    )
    code += encode_b_cond(cur_va(), ctx_fwd_va, 0x0)        # b.eq ctx_fwd
    b_not_right_pos = len(code)
    code += b"BNRT"

    # Check len == 7 ("KeyLeft")
    chk_left_va = cur_va()
    code += pack(0xF1001CFF)                                # cmp x7, #7
    b_resume_pos1 = len(code)
    code += b"BRS1"
    code += pack(
        0xB940018D,                                         # ldr w13, [x12]
        movz_x(14, 0x654B),
        movk_x(14, 0x4C79, 16),                             # "KeyL"
        0x6B0E01BF,
    )
    b_resume_pos2 = len(code)
    code += b"BRS2"
    code += pack(
        0x7940098D,                                         # ldrh w13, [x12, #4]
        movz_x(14, 0x6665),                                 # "ef"
        0x6B0E01BF,
    )
    b_resume_pos3 = len(code)
    code += b"BRS3"
    code += pack(
        0x3940198D,                                         # ldrb w13, [x12, #6]
        0x7101D1BF,                                         # cmp w13, #'t' (0x74)
    )
    b_resume_pos4 = len(code)
    code += b"BRS4"
    code += pack(movz_w(14, 3))                             # backward
    code += encode_b(cur_va(), ctx_do_cycle_va)

    ctx_resume_va = cur_va()
    code += encode_b(cur_va(), VM_BASE + ctx_hook_off + 4)

    code[b_chk_right_pos : b_chk_right_pos + 4] = encode_b_cond(leaf_va + b_chk_right_pos, chk_right_va, 0x1)
    code[b_not_tab1_pos : b_not_tab1_pos + 4] = encode_b_cond(leaf_va + b_not_tab1_pos, ctx_resume_va, 0x1)
    code[b_not_tab2_pos : b_not_tab2_pos + 4] = encode_b_cond(leaf_va + b_not_tab2_pos, ctx_resume_va, 0x1)
    code[b_chk_left_pos : b_chk_left_pos + 4] = encode_b_cond(leaf_va + b_chk_left_pos, chk_left_va, 0x1)
    code[b_not_right_pos : b_not_right_pos + 4] = encode_b(leaf_va + b_not_right_pos, ctx_resume_va)
    for pos in (b_resume_pos1, b_resume_pos2, b_resume_pos3, b_resume_pos4):
        code[pos : pos + 4] = encode_b_cond(leaf_va + pos, ctx_resume_va, 0x1)

    # Leaf E: `model.overrideNote` segmented preset bar
    note_leaf_va = cur_va()
    note_stock_va = note_leaf_va + 56
    note_use_va = note_leaf_va + 24
    code += encode_adrp_add(cur_va(), env_seed_va, 12)      # +0x00
    code += pack(
        0x3940058D,                                         # +0x08: ldrb w13, [x12, #1] (ctx_choice)
        cbnz_w(13, cur_va() + 4, note_use_va),              # +0x0c: cbnz w13, use_bar
        0x3940018D,                                         # +0x10: ldrb w13, [x12] (env_seed)
        cbz_w(13, cur_va() + 12, note_stock_va),            # +0x14: cbz w13, stock_note
    )
    assert cur_va() == note_use_va
    code += pack(
        0x510005AD,                                         # +0x18: sub w13, w13, #1
        0x71000DBF,                                         # +0x1c: cmp w13, #3
    )
    code += encode_b_cond(cur_va(), note_stock_va, 0x8)     # +0x20: b.hi stock_note
    code += encode_adrp_add(cur_va(), bar_strs_va, 0)       # +0x24: x0 = bar_strs_va
    code += pack(
        0x8B0D1400,                                         # +0x2c: add x0, x0, x13, lsl #5
        movz_x(1, _BAR_LEN),                                # +0x30: mov x1, #31
    )
    code += encode_b(cur_va(), VM_BASE + note_epilogue_off) # +0x34: b epilogue
    assert cur_va() == note_stock_va                        # +0x38 (56B)
    code += pack(orig_note_insn)                            # displaced `str x0, [sp, #slot]`
    code += encode_b(cur_va(), VM_BASE + note_hook_off + 4)

    # Leaf F: `ServerBackend.ContextWindow` live preset override
    sb_leaf_va = cur_va()
    sb_back_va = sb_leaf_va + 48
    code += pack(orig_sb_insn)                              # +0x00: displaced `ldp x0, x1, [sp, #0x20]`
    code += encode_adrp_add(cur_va(), env_seed_va, 12)      # +0x04
    code += pack(
        0x3940058D,                                         # +0x0c: ldrb w13, [x12, #1] (ctx_choice)
        cbz_w(13, cur_va() + 4, sb_back_va),                # +0x10: cbz w13, back
        0x510005AD,                                         # +0x14: sub w13, w13, #1
        0x71000DBF,                                         # +0x18: cmp w13, #3
    )
    code += encode_b_cond(cur_va(), sb_back_va, 0x8)        # +0x1c: b.hi back
    code += encode_adrp_add(cur_va(), presets_va, 0)        # +0x20: x0 = presets_va
    code += pack(
        0x8B0D0800,                                         # +0x28: add x0, x0, x13, lsl #2
        movz_x(1, 4),                                       # +0x2c: mov x1, #4
    )
    assert cur_va() == sb_back_va                           # +0x30 (48B)
    code += encode_b(cur_va(), VM_BASE + sb_hook_off + 4)

    if len(code) > CTX_UI_LEAF_ROOM:
        raise RuntimeError(f"context-window-ui leaves ({len(code)}B) exceed {CTX_UI_LEAF_ROOM}B")
    leaf_bytes = bytes(code)

    # Validate stock instructions at hook points when not yet patched.
    tab_patched = encode_b(VM_BASE + tab_hook_off, tab_leaf_va)
    if bytes(data[tab_hook_off : tab_hook_off + 4]) not in (pack(0xAA1F03E2), tab_patched):
        raise RuntimeError(f"SelectorModel.Update: unexpected KeyTab hook insn {hex(word(tab_hook_off))}")
    ctx_patched = encode_b(VM_BASE + ctx_hook_off, ctx_leaf_va)
    if bytes(data[ctx_hook_off : ctx_hook_off + 4]) not in (pack(orig_ctx_ldr), ctx_patched):
        raise RuntimeError(f"ContextModel.Update: unexpected key hook insn {hex(word(ctx_hook_off))}")

    def site(name: str, off: int, orig: bytes | None, patched: bytes) -> PatchSite:
        return PatchSite("context-window-ui", name, VM_BASE + off, off, orig, patched)

    return (
        site(
            "halloween.paint -> TUI context-window selector labels and footer",
            data_off,
            _recoverable(data, data_off, data_bytes),
            data_bytes,
        ),
        site(
            "halloween.renderLogoWith -> TUI context-window selector zero-call leaves",
            leaf_off,
            _recoverable(data, leaf_off, leaf_bytes),
            leaf_bytes,
        ),
        site(
            "model.SelectorModel.Update -> Tab cycles context window (256K/375K/512K/700K)",
            tab_hook_off,
            pack(0xAA1F03E2),
            tab_patched,
        ),
        site(
            "model.SelectorModel.Update -> Shift+Tab cycles context window backward",
            st_hook_off,
            pack(orig_st_insn),
            encode_b(VM_BASE + st_hook_off, st_leaf_va),
        ),
        site(
            "model.ContextModel.Update -> Tab/Left/Right cycles context window live",
            ctx_hook_off,
            pack(orig_ctx_ldr),
            ctx_patched,
        ),
        site(
            "model.ContextModel.footer -> advertise Tab/Left/Right window shortcut",
            footer_hook_off,
            _recoverable(data, footer_hook_off, encode_adrp_add(VM_BASE + footer_hook_off, footer_va, 1) + pack(movz_x(2, len(_PATCHED_FOOTER)))),
            encode_adrp_add(VM_BASE + footer_hook_off, footer_va, 1) + pack(movz_x(2, len(_PATCHED_FOOTER))),
        ),
        site(
            "model.overrideNote -> render segmented 256K/375K/512K/700K selector row",
            note_hook_off,
            pack(orig_note_insn),
            encode_b(VM_BASE + note_hook_off, note_leaf_va),
        ),
        site(
            "backend.(*ServerBackend).ContextWindow -> honor live TUI context-window selection",
            sb_hook_off,
            pack(orig_sb_insn),
            encode_b(VM_BASE + sb_hook_off, sb_leaf_va),
        ),
    )
