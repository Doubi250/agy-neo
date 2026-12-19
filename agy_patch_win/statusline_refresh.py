"""Windows x86-64 resolver for `statusline-refresh` (15s idle tick in userInputLoop)."""

from __future__ import annotations

import struct

from . import disasm
from .pe import PEInfo
from .x64 import (
    PatchSite,
    decode_jcc_target,
    decode_rel32,
    encode_call_rel32,
    encode_jcc_rel8,
    encode_jmp_rel32,
    find_all,
    find_calls_to,
    nops,
)

IDLE_REFRESH_NS = 15_000_000_000  # 15s in nanoseconds (0x37e11d600)


def _extract_runner_offset(data: bytes | bytearray, t_bounds: tuple[int, int], pe: PEInfo | None = None) -> int:
    """Extract `*StatusLineRunner` field offset inside `*store.Manager` from `triggerStatusLineUpdate`."""
    if disasm.HAS_ICED_X86 and pe is not None:
        win = (t_bounds[0], min(t_bounds[1], t_bounds[0] + 0x100))
        non_nop = [(off, insn) for off, insn in disasm.decode_function(data, pe, win) if not disasm.is_nop_insn(insn)]
        for i, (_, insn) in enumerate(non_nop):
            if (
                insn.mnemonic == disasm.Mnemonic.MOV
                and insn.op0_kind == disasm.OpKind.REGISTER
                and insn.op0_register in disasm.GPR64_REGS
                and insn.op1_kind == disasm.OpKind.MEMORY
                and insn.memory_base in disasm.GPR64_REGS
                and insn.memory_base not in (disasm.Register.RSP, disasm.Register.RIP)
            ):
                disp = struct.unpack("<q", struct.pack("<Q", insn.memory_displacement))[0]
                if 0x200 <= disp <= 0x2000:
                    dst = insn.op0_register
                    for _, nxt in non_nop[i + 1 : i + 12]:
                        if (
                            nxt.mnemonic == disasm.Mnemonic.TEST
                            and nxt.op0_kind == disasm.OpKind.REGISTER
                            and nxt.op1_kind == disasm.OpKind.REGISTER
                            and nxt.op0_register == dst
                            and nxt.op1_register == dst
                        ):
                            return disp
        raise RuntimeError("triggerStatusLineUpdate: could not locate runner offset via iced-x86")
    # Look for `mov rsi, QWORD PTR [rdx+disp32]` (`48 8b b2 <imm32>`) before `test rsi, rsi`
    for off in range(t_bounds[0], min(t_bounds[1], t_bounds[0] + 0x100)):
        if data[off : off + 3] == b"\x48\x8b\xb2":
            disp = struct.unpack_from("<i", data, off + 3)[0]
            if 0x200 <= disp <= 0x2000:
                return disp
    raise RuntimeError("triggerStatusLineUpdate: could not locate runner offset [rdx+disp32]")


def _extract_lastrun_offsets(
    data: bytes | bytearray, pe: PEInfo, r_bounds: tuple[int, int], time_since_va: int
) -> tuple[int, int, int]:
    """Extract `lastRun time.Time` `(wall_off, ext_off, loc_off)` from `StatusLineRunner.Run`."""
    if disasm.HAS_ICED_X86:
        non_nop = [(off, insn) for off, insn in disasm.decode_function(data, pe, r_bounds) if not disasm.is_nop_insn(insn)]
        call_indices = [
            i
            for i, (_, insn) in enumerate(non_nop)
            if insn.mnemonic == disasm.Mnemonic.CALL
            and insn.op0_kind == disasm.OpKind.NEAR_BRANCH64
            and insn.near_branch_target == time_since_va
        ]
        if len(call_indices) != 1:
            raise RuntimeError(f"StatusLineRunner.Run: expected 1 time.Since call, found {len(call_indices)}")
        ci = call_indices[0]
        found: dict[int, int] = {}
        for _, insn in reversed(non_nop[max(0, ci - 6) : ci]):
            if (
                insn.mnemonic == disasm.Mnemonic.MOV
                and insn.op0_kind == disasm.OpKind.REGISTER
                and insn.op0_register in (disasm.Register.RAX, disasm.Register.RBX, disasm.Register.RCX)
                and insn.op1_kind == disasm.OpKind.MEMORY
                and insn.memory_base in disasm.GPR64_REGS
            ):
                disp = struct.unpack("<q", struct.pack("<Q", insn.memory_displacement))[0]
                if 0 <= disp < 0x100 and insn.op0_register not in found:
                    found[insn.op0_register] = disp
        if all(r in found for r in (disasm.Register.RAX, disasm.Register.RBX, disasm.Register.RCX)):
            return found[disasm.Register.RAX], found[disasm.Register.RBX], found[disasm.Register.RCX]
        raise RuntimeError("StatusLineRunner.Run: unexpected time.Time load sequence before time.Since (iced-x86)")
    calls = find_calls_to(data, pe, r_bounds, time_since_va)
    if len(calls) != 1:
        raise RuntimeError(f"StatusLineRunner.Run: expected 1 time.Since call, found {len(calls)}")
    c = calls[0]
    # Look backward within 12 bytes for `mov rbx, [rdx+ext]`, `mov rcx, [rdx+loc]`, `mov rax, [rdx+wall]`
    win = data[c - 12 : c]
    if (
        win[0:3] == b"\x48\x8b\x5a"
        and win[4:7] == b"\x48\x8b\x4a"
        and win[8:11] == b"\x48\x8b\x42"
    ):
        ext_off, loc_off, wall_off = win[3], win[7], win[11]
        return wall_off, ext_off, loc_off
    raise RuntimeError("StatusLineRunner.Run: unexpected time.Time load sequence before time.Since")


def _build_idle_refresh_gate(
    gate_va: int,
    target_va: int,
    m_sp: int,
    runner_off: int,
    wall_off: int,
    ext_off: int,
    loc_off: int,
    time_since_va: int,
    trigger_va: int,
) -> bytes:
    """Assemble the 70-byte 15s idle statusline refresh gate jumping to `target_va`."""
    # Assemble gate (70B, zero stack-arg calls):
    #   0:  mov rax, [rsp + m_sp]              (8B)
    #   8:  mov rax, [rax + runner_off]        (7B)
    #  15:  test rax, rax                      (3B)
    #  18:  je done                            (2B) -> jumps to byte 65 (`jmp target_va`)
    #  20:  mov rbx, [rax + ext_off]           (4B)
    #  24:  mov rcx, [rax + loc_off]           (4B)
    #  28:  mov rax, [rax + wall_off]          (4B)
    #  32:  call time.Since                    (5B)
    #  37:  movabs rcx, 15s (0x37e11d600)      (10B)
    #  47:  cmp rax, rcx                       (3B)
    #  50:  jl done                            (2B) -> jumps to byte 65 (`jmp target_va`)
    #  52:  mov rax, [rsp + m_sp]              (8B)
    #  60:  call triggerStatusLineUpdate       (5B)
    #  65:  jmp target_va                      (5B)
    done_va = gate_va + 65
    patch = bytearray()
    patch += b"\x48\x8b\x84\x24" + struct.pack("<I", m_sp)
    patch += b"\x48\x8b\x80" + struct.pack("<I", runner_off)
    patch += b"\x48\x85\xc0"
    patch += encode_jcc_rel8(gate_va + 18, done_va, 0x4)  # je
    patch += b"\x48\x8b\x58" + bytes([ext_off])
    patch += b"\x48\x8b\x48" + bytes([loc_off])
    patch += b"\x48\x8b\x40" + bytes([wall_off])
    patch += encode_call_rel32(gate_va + 32, time_since_va)
    patch += b"\x48\xb9" + struct.pack("<Q", IDLE_REFRESH_NS)
    patch += b"\x48\x39\xc8"
    patch += encode_jcc_rel8(gate_va + 50, done_va, 0xC)  # jl
    patch += b"\x48\x8b\x84\x24" + struct.pack("<I", m_sp)
    patch += encode_call_rel32(gate_va + 60, trigger_va)
    patch += encode_jmp_rel32(done_va, target_va)
    return bytes(patch)


def _unique_val(hits: list[int], label: str) -> int:
    if len(hits) != 1:
        raise RuntimeError(f"userInputLoop (reworked): expected 1 {label}, got {len(hits)}")
    return hits[0]


def _resolve_site_15_ticker_gate(
    data: bytes | bytearray,
    pe: PEInfo,
    funcs: dict[str, tuple[int, int]],
    runner_off: int,
    wall_off: int,
    ext_off: int,
    loc_off: int,
    time_since_va: int,
    trigger_va: int,
) -> tuple[PatchSite, ...]:
    """Resolve `statusline-refresh` on reworked (v1.5.26+) `userInputLoop` via ticker -> selectgo -> twin."""
    u_bounds = funcs["userInputLoop"]
    u_start, u_end = u_bounds
    new_ticker_va = pe.off_to_va(funcs["timeNewTicker"][0]) if "timeNewTicker" in funcs else None
    selectgo_va = pe.off_to_va(funcs["selectgo"][0]) if "selectgo" in funcs else None
    if selectgo_va is None:
        raise RuntimeError("userInputLoop (reworked): missing required symbol `runtime.selectgo`")

    if disasm.HAS_ICED_X86:
        non_nop = [(off, insn) for off, insn in disasm.decode_function(data, pe, u_bounds) if not disasm.is_nop_insn(insn)]

        # 2. Ticker slot: `mov eax, 0x1dcd6500` + `call time.NewTicker` + `mov [rsp+T], rax`
        tick_hits: list[tuple[int, int]] = []
        for i in range(min(len(non_nop) - 2, 60)):
            _, i0 = non_nop[i]
            off1, i1 = non_nop[i + 1]
            _, i2 = non_nop[i + 2]
            if (
                i0.mnemonic == disasm.Mnemonic.MOV
                and i0.op0_kind == disasm.OpKind.REGISTER
                and i0.op0_register == disasm.Register.EAX
                and i0.op1_kind == disasm.OpKind.IMMEDIATE32
                and i0.immediate(1) == 500_000_000
                and i1.mnemonic == disasm.Mnemonic.CALL
                and i1.op0_kind == disasm.OpKind.NEAR_BRANCH64
                and (new_ticker_va is None or i1.near_branch_target == new_ticker_va)
                and i2.mnemonic == disasm.Mnemonic.MOV
                and i2.op0_kind == disasm.OpKind.MEMORY
                and i2.memory_base == disasm.Register.RSP
                and i2.op1_kind == disasm.OpKind.REGISTER
                and i2.op1_register == disasm.Register.RAX
            ):
                disp = struct.unpack("<q", struct.pack("<Q", i2.memory_displacement))[0]
                tick_hits.append((i, disp))
        if len(tick_hits) != 1:
            raise RuntimeError(f"userInputLoop (reworked): expected 1 500ms time.NewTicker setup, got {len(tick_hits)}")
        tick_idx, tick_slot = tick_hits[0]

        # 1. Manager slot: unique `mov [rsp+M], rax` in prologue before ticker setup
        mgr_hits: list[int] = []
        for _, insn in non_nop[:tick_idx]:
            if (
                insn.mnemonic == disasm.Mnemonic.MOV
                and insn.op0_kind == disasm.OpKind.MEMORY
                and insn.memory_base == disasm.Register.RSP
                and insn.op1_kind == disasm.OpKind.REGISTER
                and insn.op1_register == disasm.Register.RAX
            ):
                mgr_hits.append(struct.unpack("<q", struct.pack("<Q", insn.memory_displacement))[0])
        mgr_slot = _unique_val(mgr_hits, "prologue `mov [rsp+M], rax` manager slot")

        # 3. Ticker.C: `mov reg, [rsp+tick_slot]; mov reg, [reg]; mov [rsp+C], reg`
        chan_hits: list[int] = []
        for i in range(len(non_nop) - 2):
            _, i0 = non_nop[i]
            _, i1 = non_nop[i + 1]
            _, i2 = non_nop[i + 2]
            if (
                i0.mnemonic == disasm.Mnemonic.MOV
                and i0.op0_kind == disasm.OpKind.REGISTER
                and i0.op0_register in disasm.GPR64_REGS
                and i0.op1_kind == disasm.OpKind.MEMORY
                and i0.memory_base == disasm.Register.RSP
                and struct.unpack("<q", struct.pack("<Q", i0.memory_displacement))[0] == tick_slot
                and i1.mnemonic == disasm.Mnemonic.MOV
                and i1.op0_kind == disasm.OpKind.REGISTER
                and i1.op0_register == i0.op0_register
                and i1.op1_kind == disasm.OpKind.MEMORY
                and i1.memory_base == i0.op0_register
                and i1.memory_index == disasm.Register.NONE
                and struct.unpack("<q", struct.pack("<Q", i1.memory_displacement))[0] == 0
                and i2.mnemonic == disasm.Mnemonic.MOV
                and i2.op0_kind == disasm.OpKind.MEMORY
                and i2.memory_base == disasm.Register.RSP
                and i2.op1_kind == disasm.OpKind.REGISTER
                and i2.op1_register == i0.op0_register
            ):
                chan_hits.append(struct.unpack("<q", struct.pack("<Q", i2.memory_displacement))[0])
        chan_slot = _unique_val(chan_hits, f"Ticker.C load for slot {hex(tick_slot)}")

        # 4. Case slot: `mov reg, [rsp+chan_slot]; mov [rsp+E], reg`
        case_hits: list[int] = []
        for i in range(len(non_nop) - 1):
            _, i0 = non_nop[i]
            _, i1 = non_nop[i + 1]
            if (
                i0.mnemonic == disasm.Mnemonic.MOV
                and i0.op0_kind == disasm.OpKind.REGISTER
                and i0.op0_register in disasm.GPR64_REGS
                and i0.op1_kind == disasm.OpKind.MEMORY
                and i0.memory_base == disasm.Register.RSP
                and struct.unpack("<q", struct.pack("<Q", i0.memory_displacement))[0] == chan_slot
                and i1.mnemonic == disasm.Mnemonic.MOV
                and i1.op0_kind == disasm.OpKind.MEMORY
                and i1.memory_base == disasm.Register.RSP
                and i1.op1_kind == disasm.OpKind.REGISTER
                and i1.op1_register == i0.op0_register
            ):
                case_hits.append(struct.unpack("<q", struct.pack("<Q", i1.memory_displacement))[0])
        case_slot = _unique_val(case_hits, f"select-case store for channel slot {hex(chan_slot)}")

        # 5. selectgo: find unique call where `lea rax, [rsp+base]` and `nsends + nrecvs` encompass `case_slot`
        sel_cands: list[tuple[int, int, int]] = []
        for i, (off, insn) in enumerate(non_nop):
            if (
                insn.mnemonic == disasm.Mnemonic.CALL
                and insn.op0_kind == disasm.OpKind.NEAR_BRANCH64
                and insn.near_branch_target == selectgo_va
            ):
                base: int | None = None
                nsends: int | None = None
                nrecvs: int | None = None
                nrecvs_from_edi = False
                for _, prev in reversed(non_nop[max(0, i - 12) : i]):
                    if (
                        base is None
                        and prev.mnemonic == disasm.Mnemonic.LEA
                        and prev.op0_kind == disasm.OpKind.REGISTER
                        and prev.op0_register == disasm.Register.RAX
                        and prev.op1_kind == disasm.OpKind.MEMORY
                        and prev.memory_base == disasm.Register.RSP
                    ):
                        base = struct.unpack("<q", struct.pack("<Q", prev.memory_displacement))[0]
                    elif nsends is None and prev.op0_kind == disasm.OpKind.REGISTER and prev.op0_register in (disasm.Register.EDI, disasm.Register.RDI):
                        if prev.mnemonic == disasm.Mnemonic.XOR and prev.op1_kind == disasm.OpKind.REGISTER and prev.op1_register == prev.op0_register:
                            nsends = 0
                        elif prev.mnemonic == disasm.Mnemonic.MOV and prev.op1_kind in (disasm.OpKind.IMMEDIATE32, disasm.OpKind.IMMEDIATE64):
                            nsends = int(prev.immediate(1))
                    elif nrecvs is None and not nrecvs_from_edi and prev.op0_kind == disasm.OpKind.REGISTER and prev.op0_register in (disasm.Register.ESI, disasm.Register.RSI):
                        if prev.mnemonic == disasm.Mnemonic.XOR and prev.op1_kind == disasm.OpKind.REGISTER and prev.op1_register == prev.op0_register:
                            nrecvs = 0
                        elif prev.mnemonic == disasm.Mnemonic.MOV and prev.op1_kind in (disasm.OpKind.IMMEDIATE32, disasm.OpKind.IMMEDIATE64):
                            nrecvs = int(prev.immediate(1))
                        elif prev.mnemonic == disasm.Mnemonic.MOV and prev.op1_kind == disasm.OpKind.REGISTER and prev.op1_register in (disasm.Register.EDI, disasm.Register.RDI):
                            nrecvs_from_edi = True
                if nrecvs is None and nrecvs_from_edi and nsends is not None:
                    nrecvs = nsends
                if base is not None and nsends is not None and nrecvs is not None:
                    total = nsends + nrecvs
                    if 1 <= total <= 64 and (case_slot - base) % 16 == 0 and 0 <= (case_slot - base) // 16 < total:
                        sel_cands.append((i, off, (case_slot - base) // 16))
        if len(sel_cands) != 1:
            raise RuntimeError(f"userInputLoop (reworked): expected 1 selectgo with ticker case in range, got {sel_cands}")
        sel_idx, _, case_index = sel_cands[0]

        # 6. Dispatch: `cmp rax, const` + `je <handler>` for `case_index` and `case_index + 1`
        def _dispatch(const: int) -> int:
            tgts: list[int] = []
            for j in range(sel_idx + 1, len(non_nop) - 1):
                _, c_ins = non_nop[j]
                _, j_ins = non_nop[j + 1]
                if (
                    c_ins.mnemonic == disasm.Mnemonic.CMP
                    and c_ins.op0_kind == disasm.OpKind.REGISTER
                    and c_ins.op0_register == disasm.Register.RAX
                    and c_ins.op1_kind in (disasm.OpKind.IMMEDIATE8TO64, disasm.OpKind.IMMEDIATE32TO64, disasm.OpKind.IMMEDIATE32)
                    and c_ins.immediate(1) == const
                    and j_ins.mnemonic == disasm.Mnemonic.JE
                ):
                    tgts.append(j_ins.near_branch_target)
            return _unique_val(tgts, f"dispatch for case {const}")

        handler_va = _dispatch(case_index)
        twin_va = _dispatch(case_index + 1)
    else:
        # Pure-stdlib x86-64 fallback when iced-x86 is absent
        tick_pat = b"\xb8\x00\x65\xcd\x1d\xe8"
        tick_hits_fb: list[tuple[int, int]] = []
        for p in find_all(data, tick_pat, (u_start, min(u_end, u_start + 0x180))):
            if p + 18 <= u_end and data[p + 10 : p + 14] == b"\x48\x89\x84\x24":
                tgt = decode_rel32(data, p + 5, pe.off_to_va(p + 5), 0xE8)
                if new_ticker_va is None or tgt == new_ticker_va:
                    tick_hits_fb.append((p, struct.unpack_from("<I", data, p + 14)[0]))
        if len(tick_hits_fb) != 1:
            raise RuntimeError(f"userInputLoop (reworked): expected 1 500ms time.NewTicker setup, got {len(tick_hits_fb)}")
        tick_mov_off, tick_slot = tick_hits_fb[0]

        mgr_hits_fb = [
            struct.unpack_from("<I", data, p + 4)[0]
            for p in find_all(data, b"\x48\x89\x84\x24", (u_start, tick_mov_off))
        ]
        mgr_slot = _unique_val(mgr_hits_fb, "prologue `mov [rsp+M], rax` manager slot")

        # Ticker.C: `mov r, [rsp+tick_slot]` (7/8B) + `mov r, [r]` (3B, non-rbp/r12/r13) + `mov [rsp+C], r` (8B)
        tick_b = struct.pack("<I", tick_slot)
        chan_hits_fb: list[int] = []
        for p in range(u_start, u_end - 19):
            if data[p] in (0x48, 0x4C) and data[p + 1] == 0x8B and (data[p + 2] & 0xC7) == 0x84 and data[p + 3] == 0x24 and data[p + 4 : p + 8] == tick_b:
                rex_bit = 1 if data[p] == 0x4C else 0
                reg_low = (data[p + 2] >> 3) & 7
                if reg_low in (4, 5):
                    continue
                exp_rex2 = 0x4D if rex_bit else 0x48
                exp_modrm2 = (reg_low << 3) | reg_low
                if (
                    data[p + 8 : p + 11] == bytes([exp_rex2, 0x8B, exp_modrm2])
                    and data[p + 11 : p + 15] == bytes([data[p], 0x89, data[p + 2], 0x24])
                ):
                    chan_hits_fb.append(struct.unpack_from("<I", data, p + 15)[0])
        chan_slot = _unique_val(chan_hits_fb, f"Ticker.C load for slot {hex(tick_slot)}")

        chan_b = struct.pack("<I", chan_slot)
        case_hits_fb: list[int] = []
        for p in range(u_start, u_end - 16):
            if (
                data[p] in (0x48, 0x4C)
                and data[p + 1] == 0x8B
                and (data[p + 2] & 0xC7) == 0x84
                and data[p + 3] == 0x24
                and data[p + 4 : p + 8] == chan_b
                and data[p + 8 : p + 12] == bytes([data[p], 0x89, data[p + 2], 0x24])
            ):
                case_hits_fb.append(struct.unpack_from("<I", data, p + 12)[0])
        case_slot = _unique_val(case_hits_fb, f"select-case store for channel slot {hex(chan_slot)}")

        sel_cands_fb: list[tuple[int, int]] = []
        for call_off in find_calls_to(data, pe, u_bounds, selectgo_va):
            win = bytes(data[max(u_start, call_off - 48) : call_off])
            base_fb: int | None = None
            idx_lea = win.rfind(b"\x48\x8d\x84\x24")
            if idx_lea != -1 and idx_lea + 8 <= len(win):
                base_fb = struct.unpack_from("<I", win, idx_lea + 4)[0]
            nsends_fb: int | None = None
            if b"\x31\xff" in win or b"\x48\x31\xff" in win:
                nsends_fb = 0
            else:
                i_bf = win.rfind(b"\xbf")
                if i_bf != -1 and i_bf + 5 <= len(win):
                    nsends_fb = struct.unpack_from("<I", win, i_bf + 1)[0]
            nrecvs_fb: int | None = None
            if b"\x31\xf6" in win or b"\x48\x31\xf6" in win:
                nrecvs_fb = 0
            elif b"\x89\xfe" in win and nsends_fb is not None:
                nrecvs_fb = nsends_fb
            else:
                i_be = win.rfind(b"\xbe")
                if i_be != -1 and i_be + 5 <= len(win):
                    nrecvs_fb = struct.unpack_from("<I", win, i_be + 1)[0]
            if base_fb is not None and nsends_fb is not None and nrecvs_fb is not None:
                total_fb = nsends_fb + nrecvs_fb
                if 1 <= total_fb <= 64 and (case_slot - base_fb) % 16 == 0 and 0 <= (case_slot - base_fb) // 16 < total_fb:
                    sel_cands_fb.append((call_off, (case_slot - base_fb) // 16))
        if len(sel_cands_fb) != 1:
            raise RuntimeError(f"userInputLoop (reworked): expected 1 selectgo with ticker case in range, got {sel_cands_fb}")
        sel_off, case_index = sel_cands_fb[0]

        def _dispatch_fb(const: int) -> int:
            pats = [b"\x48\x3d" + struct.pack("<I", const)]
            if -128 <= const <= 127:
                pats.append(b"\x48\x83\xf8" + struct.pack("<b", const))
            tgts: list[int] = []
            for pat in pats:
                for cp in find_all(data, pat, (sel_off, u_end)):
                    jp = cp + len(pat)
                    dec = decode_jcc_target(data, jp, pe.off_to_va(jp))
                    if dec is not None and dec[0] == 0x4:  # je
                        tgts.append(dec[2])
            return _unique_val(tgts, f"dispatch for case {const}")

        handler_va = _dispatch_fb(case_index)
        twin_va = _dispatch_fb(case_index + 1)

    handler_off = pe.va_to_off(handler_va)
    twin_off = pe.va_to_off(twin_va)
    gate_core = _build_idle_refresh_gate(
        handler_va, twin_va, mgr_slot, runner_off, wall_off, ext_off, loc_off, time_since_va, trigger_va
    )

    if bytes(data[handler_off : handler_off + len(gate_core)]) == gate_core:
        end_scan = handler_off + len(gate_core)
        while end_scan < u_end and data[end_scan] == 0x90:
            end_scan += 1
        handler_len = end_scan - handler_off
        if not (70 <= handler_len <= 160):
            raise RuntimeError(f"userInputLoop (reworked): unexpected patched handler span {handler_len}B")
        patched = gate_core + nops(handler_len - len(gate_core))
        original: bytes | None = None
    else:
        if disasm.HAS_ICED_X86:
            def _decode_case_block(start_off: int, label: str) -> tuple[int, list[object]]:
                """Decode one select-case body, normalizing alignment-only conditional branches."""
                decoded: list[tuple[int, object]] = []
                end_off: int | None = None
                for off, insn in disasm.decode_function(data, pe, (start_off, min(u_end, start_off + 200))):
                    if disasm.is_nop_insn(insn):
                        continue
                    decoded.append((off, insn))
                    if insn.mnemonic == disasm.Mnemonic.JMP:
                        end_off = off + insn.len
                        break
                if end_off is None:
                    raise RuntimeError(f"userInputLoop (reworked): could not find trailing jmp in {label}")

                # Go may insert different NOP padding in the duplicate case bodies.  Keep
                # exact bytes for ordinary instructions, but compare conditional branches
                # by mnemonic and their normalized target (non-NOP instruction index).
                near_kinds = (
                    disasm.OpKind.NEAR_BRANCH64,
                    disasm.OpKind.NEAR_BRANCH32,
                    disasm.OpKind.NEAR_BRANCH16,
                )
                block_offsets = [off for off, _ in decoded]
                shape: list[object] = []
                for off, insn in decoded:
                    if insn.op0_kind in near_kinds:
                        if insn.mnemonic in (disasm.Mnemonic.CALL, disasm.Mnemonic.JMP):
                            shape.append((str(insn.mnemonic), insn.near_branch_target))
                            continue
                        try:
                            target_off = pe.va_to_off(insn.near_branch_target)
                        except (KeyError, ValueError):
                            target_off = -1
                        target_idx = next(
                            (idx for idx, block_off in enumerate(block_offsets) if block_off >= target_off),
                            None,
                        )
                        target = (
                            ("internal", target_idx)
                            if target_idx is not None and target_off >= start_off and target_off < end_off
                            else ("external", insn.near_branch_target)
                        )
                        shape.append(("conditional", str(insn.mnemonic), target))
                    else:
                        shape.append(bytes(data[off : off + insn.len]))
                return end_off, shape

            handler_end, handler_shape = _decode_case_block(handler_off, f"case {case_index}")
            _, twin_shape = _decode_case_block(twin_off, f"twin case {case_index + 1}")
            handler_len = handler_end - handler_off
            if handler_shape != twin_shape:
                raise RuntimeError(
                    f"userInputLoop (reworked): case {case_index} handler {hex(handler_va)} and twin {hex(twin_va)} differ"
                )
            for off, insn in disasm.decode_function(data, pe, u_bounds):
                if insn.op0_kind in (disasm.OpKind.NEAR_BRANCH64, disasm.OpKind.NEAR_BRANCH32, disasm.OpKind.NEAR_BRANCH16):
                    tgt = insn.near_branch_target
                    source_va = pe.off_to_va(off)
                    if (
                        handler_va < tgt < handler_va + handler_len
                        and not (handler_va <= source_va < handler_va + handler_len)
                    ):
                        raise RuntimeError(
                            f"userInputLoop (reworked): external branch at {hex(source_va)} lands inside handler interior ({hex(tgt)})"
                        )
        else:
            def _find_case_jmp_end(start_off: int) -> tuple[int, int] | None:
                for scan in range(start_off + 40, min(u_end, start_off + 160) - 4):
                    tgt = decode_rel32(data, scan, pe.off_to_va(scan), 0xE9)
                    if tgt is not None and pe.off_to_va(u_start) < tgt < pe.off_to_va(u_end):
                        return scan + 5, tgt
                return None

            h_res = _find_case_jmp_end(handler_off)
            t_res = _find_case_jmp_end(twin_off)
            if h_res is None or t_res is None or h_res[1] != t_res[1]:
                raise RuntimeError("userInputLoop (reworked): could not match handler/twin tail jump (stdlib)")
            handler_end = h_res[0]
            twin_end = t_res[0]
            handler_len = handler_end - handler_off
            mgr_load = b"\x48\x8b\x84\x24" + struct.pack("<I", mgr_slot)
            if mgr_load not in data[twin_off:twin_end]:
                raise RuntimeError("userInputLoop (reworked): twin handler missing manager load (stdlib)")

        if len(gate_core) > handler_len:
            raise RuntimeError(f"userInputLoop (reworked): gate ({len(gate_core)}B) exceeds {handler_len}B")
        mgr_load = b"\x48\x8b\x84\x24" + struct.pack("<I", mgr_slot)
        if mgr_load not in data[handler_off:handler_end]:
            raise RuntimeError(f"userInputLoop (reworked): case {case_index} handler does not load manager from [rsp+{hex(mgr_slot)}]")
        patched = gate_core + nops(handler_len - len(gate_core))
        original = bytes(data[handler_off:handler_end])

    return (
        PatchSite(
            "statusline-refresh",
            "store.(*Manager).userInputLoop -> 15s idle statusline refresh",
            handler_va,
            handler_off,
            original,
            patched,
        ),
    )


def _resolve_statusline_refresh_sites(
    data: bytes | bytearray, pe: PEInfo, funcs: dict[str, tuple[int, int]]
) -> tuple[PatchSite, ...]:
    """Convert the duplicate idle select case (or reworked ticker case) in `userInputLoop` into a 15s statusline refresh."""
    u_bounds = funcs["userInputLoop"]
    t_bounds = funcs["triggerStatusLineUpdate"]
    r_bounds = funcs["StatusLineRunnerRun"]
    trigger_va = pe.off_to_va(t_bounds[0])
    time_since_va = pe.off_to_va(funcs["timeSince"][0])

    runner_off = _extract_runner_offset(data, t_bounds, pe=pe)
    wall_off, ext_off, loc_off = _extract_lastrun_offsets(data, pe, r_bounds, time_since_va)

    # Locate the duplicate select case pair: `call reg` + `mov regA, [rsp+disp32]`
    # + `call <getter>` + `mov regB, [regA+disp32]` (0x1d8 in 1.5.22, 0x1e0 in 1.5.23) + `test regB, regB`
    hits: list[int] = []
    if disasm.HAS_ICED_X86:
        non_nop = [(off, insn) for off, insn in disasm.decode_function(data, pe, u_bounds) if not disasm.is_nop_insn(insn)]
        for i in range(len(non_nop) - 4):
            _, ins0 = non_nop[i]
            _, ins1 = non_nop[i + 1]
            _, ins2 = non_nop[i + 2]
            off3, ins3 = non_nop[i + 3]
            _, ins4 = non_nop[i + 4]
            if (
                ins0.mnemonic == disasm.Mnemonic.CALL
                and ins0.op0_kind == disasm.OpKind.REGISTER
                and ins1.mnemonic == disasm.Mnemonic.MOV
                and ins1.op0_kind == disasm.OpKind.REGISTER
                and ins1.op0_register in disasm.GPR64_REGS
                and ins1.op1_kind == disasm.OpKind.MEMORY
                and ins1.memory_base == disasm.Register.RSP
                and ins2.mnemonic == disasm.Mnemonic.CALL
                and ins2.op0_kind == disasm.OpKind.NEAR_BRANCH64
                and ins3.mnemonic == disasm.Mnemonic.MOV
                and ins3.op0_kind == disasm.OpKind.REGISTER
                and ins3.op0_register in disasm.GPR64_REGS
                and ins3.op1_kind == disasm.OpKind.MEMORY
                and ins3.memory_base == ins1.op0_register
                and ins4.mnemonic == disasm.Mnemonic.TEST
                and ins4.op0_kind == disasm.OpKind.REGISTER
                and ins4.op1_kind == disasm.OpKind.REGISTER
                and ins4.op0_register == ins3.op0_register
                and ins4.op1_register == ins3.op0_register
            ):
                field_disp = struct.unpack("<q", struct.pack("<Q", ins3.memory_displacement))[0]
                if 0 < field_disp < 0x1000 and field_disp % 8 == 0:
                    hits.append(off3)
    else:
        prefix = b"\xff\xd0\x48\x8b\x84\x24"
        for p in find_all(data, prefix, u_bounds):
            o = p + 15
            if (
                o + 10 <= u_bounds[1]
                and data[p + 10] == 0xE8
                and data[o : o + 3] == b"\x48\x8b\x80"
                and data[o + 7 : o + 10] == b"\x48\x85\xc0"
            ):
                field_disp = struct.unpack_from("<I", data, o + 3)[0]
                if 0 < field_disp < 0x1000 and field_disp % 8 == 0:
                    hits.append(o)
    blk2_off = None
    if len(hits) == 2 and 70 <= hits[1] - hits[0] <= 120:
        if data[hits[0] + 3 : hits[0] + 7] != data[hits[1] + 3 : hits[1] + 7]:
            raise RuntimeError("userInputLoop: duplicate select hits have mismatched field offsets")
        m_sp = struct.unpack_from("<I", data, hits[0] - 9)[0]
        blk1_off = hits[0] - 31
        blk2_off = hits[1] - 31
        if data[blk1_off : blk1_off + 4] != b"\x48\x8b\x84\x24" or data[blk2_off : blk2_off + 4] != b"\x48\x8b\x84\x24":
            raise RuntimeError("userInputLoop: failed to align duplicate select blocks")
        blk_len = blk2_off - blk1_off
        if not (80 <= blk_len <= 128):
            raise RuntimeError(f"userInputLoop: unexpected block length {blk_len}B")
        jmp_end = None
        for scan in range(blk2_off + 75, min(u_bounds[1], blk2_off + 120)):
            if data[scan] == 0xE9 and data[scan + 5 : scan + 9] == b"\x48\x8b\x84\x24":
                jmp_end = scan + 5
                break
        if jmp_end is None:
            raise RuntimeError("userInputLoop: could not determine exact end of blk2")
        blk2_size = jmp_end - blk2_off
    elif len(hits) == 1:
        blk1_off = hits[0] - 31
        m_sp = struct.unpack_from("<I", data, hits[0] - 9)[0]
        # blk1 ends at `e9 <rel32>` after `movq [rsp+0x408], xmm15` (~95 bytes after blk1_off)
        blk1_end = None
        for scan in range(blk1_off + 75, blk1_off + 120):
            if data[scan : scan + 4] == b"\x48\x8b\x84\x24" and struct.unpack_from("<I", data, scan + 4)[0] == m_sp:
                blk1_end = scan
                break
        if blk1_end is None:
            raise RuntimeError("userInputLoop: could not locate patched blk2 start")
        blk2_off = blk1_end
        # blk2 ends before `mov rax, [rsp+...] ; mov [rsp+0x1b8], rax` -> find NOP run + next mov
        end_scan = blk2_off
        while end_scan < u_bounds[1] and not (data[end_scan] == 0x90 and data[end_scan + 1 : end_scan + 5] == b"\x48\x8b\x84\x24"):
            end_scan += 1
        blk2_size = (end_scan + 1) - blk2_off
    elif len(hits) == 0:
        return _resolve_site_15_ticker_gate(
            data, pe, funcs, runner_off, wall_off, ext_off, loc_off, time_since_va, trigger_va
        )
    else:
        raise RuntimeError(f"userInputLoop: expected 1 or 2 idle select hits, found {len(hits)}")

    blk1_va = pe.off_to_va(blk1_off)
    blk2_va = pe.off_to_va(blk2_off)
    gate = _build_idle_refresh_gate(
        blk2_va, blk1_va, m_sp, runner_off, wall_off, ext_off, loc_off, time_since_va, trigger_va
    )
    if len(gate) > blk2_size:
        raise RuntimeError(f"userInputLoop: patched blk2 ({len(gate)}B) exceeds {blk2_size}B")
    patched = gate + nops(blk2_size - len(gate))

    return (
        PatchSite(
            "statusline-refresh",
            "store.(*Manager).userInputLoop -> 15s idle statusline refresh",
            blk2_va,
            blk2_off,
            None if bytes(data[blk2_off : blk2_off + len(patched)]) == patched else bytes(data[blk2_off : blk2_off + len(patched)]),
            patched,
        ),
    )
