"""Windows x86-64 resolver for `statusline-refresh` (15s idle tick in userInputLoop)."""

from __future__ import annotations

import struct

from . import disasm
from .pe import PEInfo
from .x64 import (
    PatchSite,
    decode_rel32,
    encode_call_rel32,
    encode_jcc_rel32,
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


def _resolve_statusline_refresh_sites(
    data: bytes | bytearray, pe: PEInfo, funcs: dict[str, tuple[int, int]]
) -> tuple[PatchSite, ...]:
    """Convert the duplicate idle select case in `userInputLoop` into a 15s statusline refresh."""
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
    else:
        return _resolve_site_15_ticker_gate(
            data,
            pe,
            u_bounds,
            runner_off,
            (wall_off, ext_off, loc_off),
            time_since_va,
            trigger_va,
        )

    blk1_va = pe.off_to_va(blk1_off)
    blk2_va = pe.off_to_va(blk2_off)

    # Assemble blk2 (fits comfortably in ~70B <= 94B, zero stack-arg calls):
    #   0:  mov rax, [rsp + m_sp]              (8B)
    #   8:  mov rax, [rax + runner_off]        (7B)
    #  15:  test rax, rax                      (3B)
    #  18:  je done                            (2B) -> jumps to byte 65 (`jmp blk1_va`)
    #  20:  mov rbx, [rax + ext_off]           (4B)
    #  24:  mov rcx, [rax + loc_off]           (4B)
    #  28:  mov rax, [rax + wall_off]          (4B)
    #  32:  call time.Since                    (5B)
    #  37:  movabs rcx, 15s (0x37e11d600)      (10B)
    #  47:  cmp rax, rcx                       (3B)
    #  50:  jl done                            (2B) -> jumps to byte 65 (`jmp blk1_va`)
    #  52:  mov rax, [rsp + m_sp]              (8B)
    #  60:  call triggerStatusLineUpdate       (5B)
    #  65:  jmp blk1_va                        (5B)
    #  70:  nop * (blk2_size - 70)
    done_va = blk2_va + 65
    patch = bytearray()
    patch += b"\x48\x8b\x84\x24" + struct.pack("<I", m_sp)
    patch += b"\x48\x8b\x80" + struct.pack("<I", runner_off)
    patch += b"\x48\x85\xc0"
    patch += encode_jcc_rel8(blk2_va + 18, done_va, 0x4)  # je
    patch += b"\x48\x8b\x58" + bytes([ext_off])
    patch += b"\x48\x8b\x48" + bytes([loc_off])
    patch += b"\x48\x8b\x40" + bytes([wall_off])
    patch += encode_call_rel32(blk2_va + 32, time_since_va)
    patch += b"\x48\xb9" + struct.pack("<Q", IDLE_REFRESH_NS)
    patch += b"\x48\x39\xc8"
    patch += encode_jcc_rel8(blk2_va + 50, done_va, 0xC)  # jl
    patch += b"\x48\x8b\x84\x24" + struct.pack("<I", m_sp)
    patch += encode_call_rel32(blk2_va + 60, trigger_va)
    patch += encode_jmp_rel32(done_va, blk1_va)
    if len(patch) > blk2_size:
        raise RuntimeError(f"userInputLoop: patched blk2 ({len(patch)}B) exceeds {blk2_size}B")
    patch += nops(blk2_size - len(patch))
    patched = bytes(patch)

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


def _resolve_site_15_ticker_gate(
    data: bytes | bytearray,
    pe: PEInfo,
    u_bounds: tuple[int, int],
    runner_off: int,
    lastrun_offsets: tuple[int, int, int],
    time_since_va: int,
    trigger_va: int,
) -> tuple[PatchSite, ...]:
    """Site #15 on the reworked (v1.5.26+) userInputLoop: gate the ticker case's handler.

    On x86-64 the loop is a select over 17 case channels. The ticker's `Ticker.C` case
    shares an equivalent handler with the next case; the gate overwrites the ticker
    case's copy and branches to the untouched twin. Both handlers derive the manager,
    the runner load, and the lastRun load from the binary; only the placement differs.
    """
    u_start, u_end = u_bounds
    word = lambda off: struct.unpack_from("<I", data, off)[0]

    def _unique(hits: list, label: str):
        if len(hits) != 1:
            raise RuntimeError(f"Site 15 (reworked loop): expected 1 {label}, got {len(hits)}")
        return hits[0]

    # 1. Manager slot: the first `mov [rsp + #S], rax` of the prologue.
    mgr_slot = _unique(
        [
            struct.unpack_from("<I", data, off + 4)[0]
            for off in range(u_start, min(u_end, u_start + 0x40) - 3)
            if data[off : off + 4] == b"\x48\x89\x84\x24"
        ],
        "`mov [rsp, #S], rax` in the userInputLoop prologue",
    )

    # 2. Ticker slot: `mov eax, #0x1dcd6500; call <NewTicker>; mov [rsp + #T], rax`.
    tick_hits: list[int] = []
    for off in range(u_start, min(u_end, u_start + 0x80) - 16):
        if data[off : off + 5] != b"\xb8\x00\x65\xcd\x1d":
            continue
        for off2 in range(off + 5, off + 5 + 0x10):
            if data[off2 : off2 + 4] == b"\x48\x89\x84\x24":
                tick_hits.append(struct.unpack_from("<I", data, off2 + 4)[0])
                break
    tick_slot = _unique(tick_hits, "500ms time.NewTicker setup")

    # 3. Ticker.C: `mov rdx, [rsp + #T]; mov rdx, [rdx]; mov [rsp + #C], rdx`.
    chan_hits: list[int] = []
    pref = b"\x48\x8b\x94\x24" + struct.pack("<I", tick_slot)
    pos = u_start
    while True:
        off = data.find(pref, pos, u_end)
        if off < 0:
            break
        if data[off + 8 : off + 11] == b"\x48\x8b\x12" and data[off + 11 : off + 15] == b"\x48\x89\x94\x24":
            chan_hits.append(struct.unpack_from("<I", data, off + 15)[0])
        pos = off + 1
    chan_slot = _unique(chan_hits, "Ticker.C channel slot")

    # 4. Case slot: `mov rcx, [rsp + #C]; mov [rsp + #E], rcx`.
    case_hits: list[int] = []
    pref = b"\x48\x8b\x8c\x24" + struct.pack("<I", chan_slot)
    pos = u_start
    while True:
        off = data.find(pref, pos, u_end)
        if off < 0:
            break
        if data[off + 8 : off + 12] == b"\x48\x89\x8c\x24":
            case_hits.append(struct.unpack_from("<I", data, off + 12)[0])
        pos = off + 1
    case_slot = _unique(case_hits, "select case slot")

    # 5. selectgo: `mov esi, #N` with the nearest preceding `lea rax, [rsp + #B]`.
    candidates: list[tuple[int, int]] = []
    for off in range(u_start, u_end - 4):
        if data[off] != 0xBE:
            continue
        n = word(off + 1)
        if not (1 <= n <= 64):
            continue
        call_off = None
        for ahead in range(off + 5, min(off + 0x14, u_end)):
            if data[ahead] == 0xE8:
                call_off = ahead
                break
        if call_off is None:
            continue
        base = None
        for back in range(4, 0x40):
            b = off - back
            if b < u_start:
                break
            if data[b : b + 4] == b"\x48\x8d\x84\x24":
                base = word(b + 4)
                break
        if base is None:
            continue
        if (case_slot - base) % 16 == 0 and 0 <= (case_slot - base) // 16 < n:
            candidates.append((base, n))
    base, n = _unique(candidates, "selectgo with the ticker case in range")
    case_index = (case_slot - base) // 16

    # 6. Dispatch: `cmp rax, #case; jcc handler` for the case and its twin.
    def dispatch(const: int) -> list[int]:
        if const == 0:
            pat = b"\x48\x85\xc0"
        else:
            pat = bytes([0x48, 0x83, 0xF8, const])
        targets: list[int] = []
        for off in range(u_start, u_end - len(pat) - 6):
            if data[off : off + len(pat)] != pat:
                continue
            p_off = off + len(pat)
            if data[p_off] != 0x0F or not (0x80 <= data[p_off + 1] <= 0x8F):
                continue
            pc_va = pe.off_to_va(p_off)
            disp = struct.unpack_from("<i", data, p_off + 2)[0]
            targets.append(pc_va + 6 + disp)
        return targets

    handler_va = _unique(dispatch(case_index), f"dispatch for case {case_index}")
    twin_va = _unique(dispatch(case_index + 1), f"dispatch for case {case_index + 1}")
    handler_off = pe.va_to_off(handler_va)
    twin_off = pe.va_to_off(twin_va)
    span = handler_off - twin_off
    if span <= 0:
        raise RuntimeError(f"Site 15 (reworked loop): bad handler/twin span {span}")

    # Guard against overwriting the next case handler.
    all_targets: list[int] = []
    for const in range(n):
        all_targets.extend(dispatch(const))
    next_off = min(
        (pe.va_to_off(t) for t in all_targets if t > handler_va),
        default=handler_off + span,
    )
    if next_off - handler_off < span:
        raise RuntimeError(f"Site 15 (reworked loop): handler shorter than twin span {span}")

    # 7. The gate: 15s since the last statusline update -> triggerStatusLineUpdate, then the twin.
    wall_off, ext_off, loc_off = lastrun_offsets
    gate_va = handler_va
    gate = bytearray()
    gate += b"\x48\x8b\x84\x24" + struct.pack("<I", mgr_slot)
    gate += b"\x48\x8b\x80" + struct.pack("<I", runner_off)
    gate += b"\x48\x85\xc0"
    gate += encode_jcc_rel32(gate_va + len(gate), twin_va, 0x4)  # je twin
    gate += b"\x48\x8b\x58" + bytes([ext_off])
    gate += b"\x48\x8b\x48" + bytes([loc_off])
    gate += b"\x48\x8b\x40" + bytes([wall_off])
    gate += encode_call_rel32(gate_va + len(gate), time_since_va)
    gate += b"\x48\xb9" + struct.pack("<Q", IDLE_REFRESH_NS)
    gate += b"\x48\x39\xc8"
    gate += encode_jcc_rel32(gate_va + len(gate), twin_va, 0xC)  # jl twin
    gate += b"\x48\x8b\x84\x24" + struct.pack("<I", mgr_slot)
    gate += encode_call_rel32(gate_va + len(gate), trigger_va)
    gate += encode_jmp_rel32(gate_va + len(gate), twin_va)
    if len(gate) > span:
        raise RuntimeError(f"Site 15 (reworked loop): gate {len(gate)}B exceeds twin span {span}B")
    patched = bytes(gate) + nops(span - len(gate))

    canvas = bytes(data[handler_off : handler_off + span])
    return (
        PatchSite(
            "statusline-refresh",
            "store.(*Manager).userInputLoop -> 15s idle statusline refresh",
            handler_va,
            handler_off,
            canvas,
            patched,
        ),
    )
