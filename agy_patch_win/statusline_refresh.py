"""Windows x86-64 resolver for `statusline-refresh` (15s idle tick in userInputLoop)."""

from __future__ import annotations

import struct

from . import disasm
from .pe import PEInfo
from .x64 import (
    PatchSite,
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
        raise RuntimeError(f"userInputLoop: expected 1 or 2 idle select hits, found {len(hits)}")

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
