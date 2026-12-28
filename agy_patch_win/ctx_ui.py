"""Windows x86-64 interactive TUI context-window selector (`256K` / `375K` / `512K` / `700K`).

Ports upstream `agy_patch/ctx_ui.py` to PE32+ x86-64 with zero added Go calls:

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

from agy_patch.ctx_ui import (
    _BAR_LEN,
    _BAR_STRIDE,
    _BAR_STRS,
    _PATCHED_FOOTER,
    _PRESETS,
    _STOCK_FOOTER,
)

from . import disasm
from .caves import (
    CTX_UI_DATA_ROOM,
    CTX_UI_LEAF_ROOM,
    ctx_state_vas,
    render_logo_cave_layout,
)
from .pe import PEInfo
from .x64 import (
    PatchSite,
    assemble_x64,
    decode_jcc_target,
    decode_rel32,
    encode_jcc_rel32,
    encode_jmp_rel32,
    encode_rip_lea,
    find_all,
    find_calls_to,
    find_rip_leas,
    nops,
    recoverable,
)


def _compute_label_offsets(ops: list) -> dict[str, int]:
    labels: dict[str, int] = {}
    pos = 0
    for item in ops:
        if isinstance(item, str):
            labels[item] = pos
        elif isinstance(item, (bytes, bytearray)):
            pos += len(item)
        elif item[0] in ("jmp8", "jcc8"):
            pos += 2
        elif item[0] in ("jmp32", "call32"):
            pos += 5
        elif item[0] == "jcc32":
            pos += 6
        elif item[0] == "lea64":
            pos += 7
        elif item[0] == "rip_mem":
            pos += len(item[1]) + 4
        else:
            raise ValueError(f"Unsupported op {item!r}")
    return labels


def _resolve_context_window_ui_sites(
    data: bytes | bytearray, pe: PEInfo, funcs: dict[str, tuple[int, int]]
) -> tuple[PatchSite, ...]:
    """Wire interactive 256K/375K/512K/700K switching into `/model`, `/context`, and `ServerBackend`."""
    env_seed_va, ctx_choice_va = ctx_state_vas(data, pe, funcs)
    layout = render_logo_cave_layout(funcs)
    data_off = layout["ctx_ui_data"]
    data_va = pe.off_to_va(data_off)
    leaf_off = layout["ctx_ui_leaf"]
    leaf_va = pe.off_to_va(leaf_off)

    # 1. Read-only strings in `halloween.renderLogoWith` (`CTX_UI_DATA_ROOM = 256B`).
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

    # 2. Locate hook sites across SelectorModel.Update, ContextModel.Update, ContextModel.footer,
    #    model.overrideNote, and ServerBackend.ContextWindow.
    su = funcs["selectorUpdate"]

    # 2a. SelectorModel.Update -> Shift+Tab non-orchestrator/empty exit (`0x1459ee73f`).
    # Anchor on 8-byte `"shift+ta"` immediate `0x61742b7466696873` (`48 b? 73 68 69 66 74 2b 74 61`).
    st_imm = struct.pack("<Q", 0x61742B7466696873)
    st_hits = find_all(data, st_imm, su)
    if len(st_hits) != 1:
        raise RuntimeError(f"SelectorModel.Update: expected 1 'shift+tab' check, found {len(st_hits)}")
    st_start = st_hits[0]
    st_scan_hi = min(su[1], st_start + 0x160)
    # Find shared target of `test r9, r9; jl target` (`4d 85 c9 0f 8c <rel32>`) and `test rbx, rbx; je target` (`48 85 db 74 <rel8>`).
    jl_targets: list[int] = []
    for o in find_all(data, b"\x4d\x85\xc9", (st_start, st_scan_hi)):
        dec = decode_jcc_target(data, o + 3, pe.off_to_va(o + 3))
        if dec is not None and dec[0] == 0xC:  # jl
            jl_targets.append(pe.va_to_off(dec[2]))
    je_targets: list[int] = []
    for o in find_all(data, b"\x48\x85\xdb", (st_start, st_scan_hi)):
        dec = decode_jcc_target(data, o + 3, pe.off_to_va(o + 3))
        if dec is not None and dec[0] == 0x4:  # je
            je_targets.append(pe.va_to_off(dec[2]))
    shared_st = [t for t in jl_targets if t in je_targets]
    if len(shared_st) != 1:
        raise RuntimeError(f"SelectorModel.Update: expected 1 shared Shift+Tab no-op exit, found {shared_st}")
    st_hook_off = shared_st[0]

    # 2b. SelectorModel.Update -> KeyTab single-variant/disabled no-op exit (`0x1459eecd2`).
    # Anchor on `"KeyT"` (`4b 65 79 54`) followed within 24B by `"ab"` (`61 62`).
    kt_hits = [
        o
        for o in find_all(data, b"KeyT", su)
        if data.find(b"ab", o + 4, min(su[1], o + 24)) != -1
    ]
    if len(kt_hits) != 1:
        raise RuntimeError(f"SelectorModel.Update: expected 1 'KeyTab' check, found {len(kt_hits)}")
    kt_start = kt_hits[0]
    kt_scan_hi = min(su[1], kt_start + 0x260)
    # Stock pattern in KeyTab handler:
    #   cmp r11, 1 (`49 83 fb 01`) ; jle noop_exit (`0f 8e <rel32>`)
    #   [nop] ; test r10b, r10b (`45 84 d2`) ; jne noop_exit (`0f 85 <rel32>`)
    tab_jle_hits: list[tuple[int, int]] = []
    for o in find_all(data, b"\x49\x83\xfb\x01", (kt_start, kt_scan_hi)):
        dec = decode_jcc_target(data, o + 4, pe.off_to_va(o + 4))
        if dec is not None and dec[0] == 0xE and dec[1] == 6:
            tab_jle_hits.append((o + 4, dec[2]))
    if len(tab_jle_hits) != 1:
        raise RuntimeError(f"SelectorModel.Update: expected 1 KeyTab variant<=1 jle, found {len(tab_jle_hits)}")
    tab_jle_off, tab_jle_tgt_va = tab_jle_hits[0]

    tab_jne_hits: list[tuple[int, int]] = []
    for o in find_all(data, b"\x45\x84\xd2", (tab_jle_off + 6, min(kt_scan_hi, tab_jle_off + 24))):
        dec = decode_jcc_target(data, o + 3, pe.off_to_va(o + 3))
        if dec is not None and dec[0] == 0x5 and dec[1] == 6:
            tab_jne_hits.append((o + 3, dec[2]))
    if len(tab_jne_hits) != 1:
        raise RuntimeError(f"SelectorModel.Update: expected 1 KeyTab disabled-row jne, found {len(tab_jne_hits)}")
    tab_jne_off, tab_jne_tgt_va = tab_jne_hits[0]
    if tab_jle_tgt_va != tab_jne_tgt_va:
        raise RuntimeError("SelectorModel.Update: KeyTab jle and jne targets diverge")

    # Locate the 4B stock noop exit (`xor eax, eax; jmp short tab_join`, `31 c0 eb <rel8>`) in KeyTab tail.
    noop_exits = [
        (o, o + 4 + struct.unpack_from("<b", data, o + 3)[0])
        for o in find_all(data, b"\x31\xc0\xeb", (tab_jne_off + 6, min(su[1], tab_jne_off + 0x480)))
        if o + 4 < su[1]
        and data[o + 4 + struct.unpack_from("<b", data, o + 3)[0] : o + 4 + struct.unpack_from("<b", data, o + 3)[0] + 4]
        == b"\x48\x89\x84\x24"  # mov [rsp+disp32], rax
    ]
    if not (leaf_va <= tab_jle_tgt_va < leaf_va + CTX_UI_LEAF_ROOM):
        tab_noop_off = pe.va_to_off(tab_jle_tgt_va)
        if data[tab_noop_off : tab_noop_off + 3] != b"\x31\xc0\xeb":
            raise RuntimeError("SelectorModel.Update: KeyTab noop exit is not `xor eax, eax; jmp short join`")
        tab_join_off = tab_noop_off + 4 + struct.unpack_from("<b", data, tab_noop_off + 3)[0]
    else:
        if len(noop_exits) != 1:
            raise RuntimeError(f"SelectorModel.Update: could not recover KeyTab noop exit on patched binary ({len(noop_exits)})")
        tab_noop_off, tab_join_off = noop_exits[0]
    tab_noop_va = pe.off_to_va(tab_noop_off)
    tab_join_va = pe.off_to_va(tab_join_off)

    # 2c. ContextModel.Update -> after `(*scrollPanel).handleScroll` (`0x14590d428`).
    cu = funcs["contextUpdate"]
    hs_calls = find_calls_to(data, pe, cu, pe.off_to_va(funcs["scrollPanelHandleScroll"][0]))
    if len(hs_calls) != 1:
        raise RuntimeError(f"ContextModel.Update: expected 1 handleScroll call, found {len(hs_calls)}")
    hs = hs_calls[0]
    # Skip optional alignment NOPs after `call handleScroll` to `test al, al; jne rel32`.
    t_idx = data.find(b"\x84\xc0\x0f\x85", hs + 5, min(cu[1], hs + 20))
    if t_idx < 0:
        raise RuntimeError("ContextModel.Update: expected `test al, al; jne` after handleScroll")
    ctx_hook_off = t_idx + 8  # 5B `mov rdx, [rsp+act_len_slot]` (`48 8b 54 24 <u8>`)
    if data[ctx_hook_off + 5 : ctx_hook_off + 9] != b"\x48\x83\xfa\x09":  # cmp rdx, 9 ("KeyEscape")
        raise RuntimeError("ContextModel.Update: expected `cmp rdx, 9` after action len load")
    jne_dec = decode_jcc_target(data, ctx_hook_off + 9, pe.off_to_va(ctx_hook_off + 9))
    if jne_dec is None or jne_dec[0] != 0x5:
        raise RuntimeError("ContextModel.Update: expected `jne noop_ret` after `cmp rdx, 9`")
    ctx_noop_ret_va = jne_dec[2]
    ptr_load_off = ctx_hook_off + 9 + jne_dec[1] + 10  # after `mov rdx, 0x706163734579654b` (10B)
    if data[ptr_load_off : ptr_load_off + 4] != b"\x4c\x8b\x54\x24":  # mov r10, [rsp+act_ptr_slot]
        raise RuntimeError("ContextModel.Update: expected `mov r10, [rsp+disp8]` for action ptr")
    ctx_act_ptr_slot = data[ptr_load_off + 4]
    ctx_act_len_slot = ctx_act_ptr_slot - 8
    orig_ctx_mov = b"\x48\x8b\x54\x24" + bytes([ctx_act_len_slot])  # mov rdx, [rsp+act_len_slot] (5B)
    ctx_resume_va = pe.off_to_va(ctx_hook_off + 5)

    # 2d. ContextModel.footer -> replace footer text & length with window-key hint.
    cf = funcs["contextFooter"]
    footer_hits: list[tuple[int, int, int, int]] = []
    for lea_off, rex, modrm, tva in find_rip_leas(data, pe, cf):
        if rex != 0x48 or lea_off < cf[0] + 12:
            continue
        mov_off = lea_off - 12
        if data[mov_off : mov_off + 4] != b"\x48\xc7\x84\x24":  # mov qword ptr [rsp+disp32], imm32
            continue
        imm_len = struct.unpack_from("<I", data, mov_off + 8)[0]
        if tva == footer_va and imm_len == len(_PATCHED_FOOTER):
            footer_hits.append((mov_off, lea_off, modrm, imm_len))
        elif imm_len == len(_STOCK_FOOTER):
            toff = pe.try_va_to_off(tva)
            if toff is not None and bytes(data[toff : toff + len(_STOCK_FOOTER)]) == _STOCK_FOOTER:
                footer_hits.append((mov_off, lea_off, modrm, imm_len))
    if len(footer_hits) != 1:
        raise RuntimeError(f"ContextModel.footer: expected 1 footer string load, found {len(footer_hits)}")
    footer_mov_off, footer_lea_off, footer_modrm, _ = footer_hits[0]
    footer_len_disp32 = bytes(data[footer_mov_off + 4 : footer_mov_off + 8])
    footer_patched = (
        b"\x48\xc7\x84\x24"
        + footer_len_disp32
        + struct.pack("<I", len(_PATCHED_FOOTER))
        + encode_rip_lea(pe.off_to_va(footer_lea_off), footer_va, 0x48, footer_modrm)
    )

    # 2e. model.overrideNote -> return segmented preset bar right after AutoCompactOverrideSpec.
    on = funcs["overrideNote"]
    ac_calls = find_calls_to(data, pe, on, pe.off_to_va(funcs["autoCompactOverrideSpec"][0]))
    if len(ac_calls) != 1:
        raise RuntimeError(f"model.overrideNote: expected 1 AutoCompactOverrideSpec call, found {len(ac_calls)}")
    note_hook_off = ac_calls[0] + 5  # 5B `mov [rsp+disp8], rax` (`48 89 44 24 <u8>`)
    epi_hits = find_all(data, b"\xc9\xc3", (note_hook_off + 5, on[1]))
    if len(epi_hits) != 1:
        raise RuntimeError(f"model.overrideNote: expected 1 `leave; ret` epilogue, found {len(epi_hits)}")
    note_epilogue_va = pe.off_to_va(epi_hits[0])

    # 2f. backend.(*ServerBackend).ContextWindow -> honor live ctx_choice on normal return.
    sb = funcs["serverBackendContextWindow"]
    sb_ret_hits = [
        o
        for o in range(sb[0] + 2, sb[1] - 12)
        if data[o - 2 : o] == b"\xff\xd0"  # call rax (defer unlock right before normal return)
        and data[o + 5 : o + 9] == b"\x48\x8b\x5c\x24"  # mov rbx, [rsp+disp8]
        and data[o + 10 : o + 12] == b"\xc9\xc3"  # leave; ret
    ]
    if len(sb_ret_hits) != 1:
        raise RuntimeError(f"ServerBackend.ContextWindow: expected 1 normal return block, found {len(sb_ret_hits)}")
    sb_hook_off = sb_ret_hits[0]
    sb_resume_va = pe.off_to_va(sb_hook_off + 5)
    sb_epilogue_va = pe.off_to_va(sb_hook_off + 10)

    # Recover displaced instructions cleanly on both stock and already-patched binaries.
    def _is_leaf_jmp(off: int) -> int | None:
        if data[off] == 0xE9:
            tgt = decode_rel32(data, off, pe.off_to_va(off), 0xE9)
            if tgt is not None and leaf_va <= tgt < leaf_va + CTX_UI_LEAF_ROOM:
                return pe.va_to_off(tgt)
        return None

    st_patched_tgt = _is_leaf_jmp(st_hook_off)
    if st_patched_tgt is None:
        orig_st_insn = bytes(data[st_hook_off : st_hook_off + 8])
    else:
        # In Leaf C (`.st_leaf`), displaced 8B `lea rdi, [rsp+disp32]` sits right before `jmp st_hook+8`.
        st_resume_va = pe.off_to_va(st_hook_off + 8)
        orig_st_insn = None
        for k in range(st_patched_tgt + 8, min(leaf_off + CTX_UI_LEAF_ROOM - 5, st_patched_tgt + 64)):
            if data[k] == 0xE9 and decode_rel32(data, k, pe.off_to_va(k), 0xE9) == st_resume_va:
                orig_st_insn = bytes(data[k - 8 : k])
                break
        if orig_st_insn is None:
            raise RuntimeError("SelectorModel.Update: failed to recover displaced Shift+Tab instruction")
    if orig_st_insn[:4] != b"\x48\x8d\xbc\x24":  # lea rdi, [rsp+disp32]
        raise RuntimeError(f"SelectorModel.Update: unexpected Shift+Tab displaced insn {orig_st_insn.hex()}")

    note_patched_tgt = _is_leaf_jmp(note_hook_off)
    if note_patched_tgt is None:
        orig_note_insn = bytes(data[note_hook_off : note_hook_off + 5])
    else:
        note_resume_va = pe.off_to_va(note_hook_off + 5)
        orig_note_insn = None
        for k in range(note_patched_tgt + 5, min(leaf_off + CTX_UI_LEAF_ROOM - 5, note_patched_tgt + 96)):
            if data[k] == 0xE9 and decode_rel32(data, k, pe.off_to_va(k), 0xE9) == note_resume_va:
                orig_note_insn = bytes(data[k - 5 : k])
                break
        if orig_note_insn is None:
            raise RuntimeError("model.overrideNote: failed to recover displaced spill instruction")
    if orig_note_insn[:4] != b"\x48\x89\x44\x24":  # mov [rsp+disp8], rax
        raise RuntimeError(f"model.overrideNote: unexpected displaced spill insn {orig_note_insn.hex()}")

    sb_patched_tgt = _is_leaf_jmp(sb_hook_off)
    if sb_patched_tgt is None:
        orig_sb_insn = bytes(data[sb_hook_off : sb_hook_off + 5])
    else:
        orig_sb_insn = None
        for k in range(sb_patched_tgt + 5, min(leaf_off + CTX_UI_LEAF_ROOM - 5, sb_patched_tgt + 64)):
            if data[k] == 0xE9 and decode_rel32(data, k, pe.off_to_va(k), 0xE9) == sb_resume_va:
                orig_sb_insn = bytes(data[k - 5 : k])
                break
        if orig_sb_insn is None:
            raise RuntimeError("ServerBackend.ContextWindow: failed to recover displaced load instruction")
    if orig_sb_insn[:4] != b"\x48\x8b\x44\x24":  # mov rax, [rsp+disp8]
        raise RuntimeError(f"ServerBackend.ContextWindow: unexpected displaced load {orig_sb_insn.hex()}")

    # 3. Assemble the 6 zero-call x86-64 leaves in `halloween.renderLogoWith` (`CTX_UI_LEAF_ROOM = 512B`).
    # Register discipline for `.cycle_preset`:
    #   Inputs : r10d = step (+1 forward or +3 backward), r11 = return VA
    #   Clobbers: ecx, r10d, r11 (NEVER touches rax, rbx, rdx, rsi, rdi, r8, r9, r12..r15, rbp, rsp!)
    ops: list = [
        # --- Leaf A: `.cycle_preset` ---
        ".cycle_preset",
        ("rip_mem", b"\x0f\xb6\x0d", ctx_choice_va),        # movzx ecx, byte ptr [rip -> ctx_choice]
        b"\x85\xc9",                                         # test ecx, ecx
        ("jcc8", 0x5, ".cp_have"),                           # jne .cp_have
        ("rip_mem", b"\x0f\xb6\x0d", env_seed_va),          # movzx ecx, byte ptr [rip -> env_seed]
        b"\x85\xc9",                                         # test ecx, ecx
        ("jcc8", 0x5, ".cp_have"),                           # jne .cp_have
        b"\xb9\x03\x00\x00\x00",                             # mov ecx, 3 (fallback 512K)
        ".cp_have",
        b"\xff\xc9",                                         # dec ecx (0..3)
        b"\x44\x01\xd1",                                     # add ecx, r10d
        b"\x83\xe1\x03",                                     # and ecx, 3
        b"\xff\xc1",                                         # inc ecx (1..4)
        ("rip_mem", b"\x88\x0d", ctx_choice_va),             # mov byte ptr [rip -> ctx_choice], cl
        b"\x41\xff\xe3",                                     # jmp r11

        # --- Leaf B: `/model` KeyTab (cycles forward, clears eax, jumps to tab_join_va) ---
        ".tab_leaf",
        b"\x41\xba\x01\x00\x00\x00",                         # mov r10d, 1
        ("lea64", (0x4C, 0x1D), ".tab_done"),                # lea r11, [rip -> .tab_done]
        ("jmp32", ".cycle_preset"),
        ".tab_done",
        b"\x31\xc0",                                         # xor eax, eax
        ("jmp32", tab_join_va),

        # --- Leaf C: `/model` Shift+Tab (cycles backward when r9 >= 0, runs orig_st_insn, resumes st_hook+8) ---
        ".st_leaf",
        b"\x4d\x85\xc9",                                     # test r9, r9
        ("jcc8", 0x8, ".st_skip"),                           # js .st_skip (empty rows -> r9 == -1)
        b"\x41\xba\x03\x00\x00\x00",                         # mov r10d, 3 (backward)
        ("lea64", (0x4C, 0x1D), ".st_skip"),                 # lea r11, [rip -> .st_skip]
        ("jmp32", ".cycle_preset"),
        ".st_skip",
        orig_st_insn,                                        # displaced 8B `lea rdi, [rsp+disp32]`
        ("jmp32", pe.off_to_va(st_hook_off + 8)),

        # --- Leaf D: `/context` Tab / Right / Left handler ---
        ".ctx_leaf",
        orig_ctx_mov,                                        # mov rdx, [rsp+act_len_slot]
        b"\x4c\x8b\x44\x24" + bytes([ctx_act_ptr_slot]),     # mov r8, [rsp+act_ptr_slot]
        # Check len == 6 ("KeyTab")
        b"\x48\x83\xfa\x06",                                 # cmp rdx, 6
        ("jcc8", 0x5, ".ctx_chk_right"),                     # jne
        b"\x41\x81\x38KeyT",                                 # cmp dword ptr [r8], "KeyT"
        ("jcc8", 0x5, ".ctx_resume"),                        # jne
        b"\x66\x41\x81\x78\x04ab",                           # cmp word ptr [r8+4], "ab"
        ("jcc8", 0x5, ".ctx_resume"),                        # jne
        ".ctx_fwd",
        b"\x41\xba\x01\x00\x00\x00",                         # mov r10d, 1
        ".ctx_do_cycle",
        ("lea64", (0x4C, 0x1D), ".ctx_noop"),                # lea r11, [rip -> .ctx_noop]
        ("jmp32", ".cycle_preset"),
        ".ctx_noop",
        ("jmp32", ctx_noop_ret_va),
        # Check len == 8 ("KeyRight")
        ".ctx_chk_right",
        b"\x48\x83\xfa\x08",                                 # cmp rdx, 8
        ("jcc8", 0x5, ".ctx_chk_left"),                      # jne
        b"\x48\xb8KeyRight",                                 # mov rax, "KeyRight"
        b"\x49\x39\x00",                                     # cmp [r8], rax
        ("jcc8", 0x4, ".ctx_fwd"),                           # je .ctx_fwd
        ("jmp8", ".ctx_resume"),
        # Check len == 7 ("KeyLeft")
        ".ctx_chk_left",
        b"\x48\x83\xfa\x07",                                 # cmp rdx, 7
        ("jcc8", 0x5, ".ctx_resume"),                        # jne
        b"\x41\x81\x38KeyL",                                 # cmp dword ptr [r8], "KeyL"
        ("jcc8", 0x5, ".ctx_resume"),                        # jne
        b"\x66\x41\x81\x78\x04ef",                           # cmp word ptr [r8+4], "ef"
        ("jcc8", 0x5, ".ctx_resume"),                        # jne
        b"\x41\x80\x78\x06t",                                # cmp byte ptr [r8+6], 't'
        ("jcc8", 0x5, ".ctx_resume"),                        # jne
        b"\x41\xba\x03\x00\x00\x00",                         # mov r10d, 3 (backward)
        ("jmp8", ".ctx_do_cycle"),
        ".ctx_resume",
        ("jmp32", ctx_resume_va),

        # --- Leaf E: `model.overrideNote` segmented preset bar ---
        ".note_leaf",
        ("rip_mem", b"\x0f\xb6\x0d", ctx_choice_va),        # movzx ecx, byte ptr [rip -> ctx_choice]
        b"\x85\xc9",                                         # test ecx, ecx
        ("jcc8", 0x5, ".note_use"),                          # jne .note_use
        ("rip_mem", b"\x0f\xb6\x0d", env_seed_va),          # movzx ecx, byte ptr [rip -> env_seed]
        b"\x85\xc9",                                         # test ecx, ecx
        ("jcc8", 0x4, ".note_stock"),                        # je .note_stock
        ".note_use",
        b"\xff\xc9",                                         # dec ecx
        b"\x83\xf9\x03",                                     # cmp ecx, 3
        ("jcc8", 0x7, ".note_stock"),                        # ja .note_stock
        b"\xc1\xe1\x05",                                     # shl ecx, 5 (* 32)
        ("lea64", (0x48, 0x05), bar_strs_va),                # lea rax, [rip -> bar_strs_va]
        b"\x48\x01\xc8",                                     # add rax, rcx
        b"\xbb" + struct.pack("<I", _BAR_LEN),               # mov ebx, 31
        ("jmp32", note_epilogue_va),
        ".note_stock",
        orig_note_insn,                                      # displaced 5B `mov [rsp+disp8], rax`
        ("jmp32", pe.off_to_va(note_hook_off + 5)),

        # --- Leaf F: `ServerBackend.ContextWindow` live preset override ---
        ".sb_leaf",
        ("rip_mem", b"\x0f\xb6\x0d", ctx_choice_va),        # movzx ecx, byte ptr [rip -> ctx_choice]
        b"\x85\xc9",                                         # test ecx, ecx
        ("jcc8", 0x4, ".sb_stock"),                          # je .sb_stock
        b"\xff\xc9",                                         # dec ecx
        b"\x83\xf9\x03",                                     # cmp ecx, 3
        ("jcc8", 0x7, ".sb_stock"),                          # ja .sb_stock
        ("lea64", (0x48, 0x05), presets_va),                 # lea rax, [rip -> presets_va]
        b"\x48\x8d\x04\x88",                                 # lea rax, [rax + rcx*4]
        b"\xbb\x04\x00\x00\x00",                             # mov ebx, 4
        ("jmp32", sb_epilogue_va),
        ".sb_stock",
        orig_sb_insn,                                        # displaced 5B `mov rax, [rsp+disp8]`
        ("jmp32", sb_resume_va),
    ]

    lbls = _compute_label_offsets(ops)
    leaf_bytes = assemble_x64(leaf_va, ops)
    if len(leaf_bytes) > CTX_UI_LEAF_ROOM:
        raise RuntimeError(f"context-window-ui leaves ({len(leaf_bytes)}B) exceed {CTX_UI_LEAF_ROOM}B")

    tab_leaf_va = leaf_va + lbls[".tab_leaf"]
    st_leaf_va = leaf_va + lbls[".st_leaf"]
    ctx_leaf_va = leaf_va + lbls[".ctx_leaf"]
    note_leaf_va = leaf_va + lbls[".note_leaf"]
    sb_leaf_va = leaf_va + lbls[".sb_leaf"]

    tab_jle_orig = encode_jcc_rel32(pe.off_to_va(tab_jle_off), tab_noop_va, 0xE)
    tab_jle_patched = encode_jcc_rel32(pe.off_to_va(tab_jle_off), tab_leaf_va, 0xE)
    tab_jne_orig = encode_jcc_rel32(pe.off_to_va(tab_jne_off), tab_noop_va, 0x5)
    tab_jne_patched = encode_jcc_rel32(pe.off_to_va(tab_jne_off), tab_leaf_va, 0x5)
    st_patched = encode_jmp_rel32(pe.off_to_va(st_hook_off), st_leaf_va) + nops(3)
    ctx_patched = encode_jmp_rel32(pe.off_to_va(ctx_hook_off), ctx_leaf_va)
    note_patched = encode_jmp_rel32(pe.off_to_va(note_hook_off), note_leaf_va)
    sb_patched = encode_jmp_rel32(pe.off_to_va(sb_hook_off), sb_leaf_va)

    if bytes(data[ctx_hook_off : ctx_hook_off + 5]) not in (orig_ctx_mov, ctx_patched):
        raise RuntimeError(
            f"ContextModel.Update: unexpected key hook bytes {bytes(data[ctx_hook_off : ctx_hook_off + 5]).hex()}"
        )

    def site(name: str, off: int, orig: bytes | None, patched: bytes) -> PatchSite:
        return PatchSite("context-window-ui", name, pe.off_to_va(off), off, orig, patched)

    return (
        site(
            "halloween.renderLogoWith -> TUI context-window selector labels and footer",
            data_off,
            recoverable(data, data_off, data_bytes),
            data_bytes,
        ),
        site(
            "halloween.renderLogoWith -> TUI context-window selector zero-call leaves",
            leaf_off,
            recoverable(data, leaf_off, leaf_bytes),
            leaf_bytes,
        ),
        site(
            "model.SelectorModel.Update -> Tab cycles context window on single-variant rows",
            tab_jle_off,
            tab_jle_orig,
            tab_jle_patched,
        ),
        site(
            "model.SelectorModel.Update -> Tab cycles context window on non-variant rows",
            tab_jne_off,
            tab_jne_orig,
            tab_jne_patched,
        ),
        site(
            "model.SelectorModel.Update -> Shift+Tab cycles context window backward",
            st_hook_off,
            orig_st_insn,
            st_patched,
        ),
        site(
            "model.ContextModel.Update -> Tab/Left/Right cycles context window live",
            ctx_hook_off,
            orig_ctx_mov,
            ctx_patched,
        ),
        site(
            "model.ContextModel.footer -> advertise Tab/Left/Right window shortcut",
            footer_mov_off,
            recoverable(data, footer_mov_off, footer_patched),
            footer_patched,
        ),
        site(
            "model.overrideNote -> render segmented 256K/375K/512K/700K selector row",
            note_hook_off,
            orig_note_insn,
            note_patched,
        ),
        site(
            "backend.(*ServerBackend).ContextWindow -> honor live TUI context-window selection",
            sb_hook_off,
            orig_sb_insn,
            sb_patched,
        ),
    )
