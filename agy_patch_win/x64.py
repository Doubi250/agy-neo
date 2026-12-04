"""x86-64 instruction encoding, RIP-relative decoding, and unique-anchor search helpers."""

from __future__ import annotations

import struct
from typing import NamedTuple

from . import disasm
from .pe import PEInfo

NOP = b"\x90"
RET = b"\xC3"


class PatchSite(NamedTuple):
    domain: str
    name: str
    va: int
    offset: int
    original: bytes | None  # None when variable relocations require pattern validation
    patched: bytes


def nops(count: int) -> bytes:
    """Return `count` bytes of `nop` padding."""
    if count < 0:
        raise ValueError(f"Negative NOP padding count: {count}")
    return NOP * count


def encode_jmp_rel32(pc_va: int, target_va: int) -> bytes:
    """Encode 5-byte `jmp rel32` (`E9 cd`)."""
    disp = target_va - (pc_va + 5)
    return b"\xE9" + struct.pack("<i", disp)


def encode_jmp_rel8(pc_va: int, target_va: int) -> bytes:
    """Encode 2-byte `jmp rel8` (`EB cb`)."""
    disp = target_va - (pc_va + 2)
    return b"\xEB" + struct.pack("<b", disp)


def encode_call_rel32(pc_va: int, target_va: int) -> bytes:
    """Encode 5-byte `call rel32` (`E8 cd`)."""
    disp = target_va - (pc_va + 5)
    return b"\xE8" + struct.pack("<i", disp)


def encode_jcc_rel32(pc_va: int, target_va: int, cc: int) -> bytes:
    """Encode 6-byte `jcc rel32` (`0F 8x cd`), where `cc` is condition nibble 0x0..0xF."""
    disp = target_va - (pc_va + 6)
    return bytes([0x0F, 0x80 | (cc & 0xF)]) + struct.pack("<i", disp)


def encode_jcc_rel8(pc_va: int, target_va: int, cc: int) -> bytes:
    """Encode 2-byte `jcc rel8` (`7x cb`), where `cc` is condition nibble 0x0..0xF."""
    disp = target_va - (pc_va + 2)
    return bytes([0x70 | (cc & 0xF)]) + struct.pack("<b", disp)


def decode_rel32(data: bytes | bytearray, off: int, pc_va: int, opcode: int) -> int | None:
    """Decode `opcode rel32` (`E8` / `E9`) target VA, or None if opcode differs."""
    if data[off] != opcode:
        return None
    disp = struct.unpack_from("<i", data, off + 1)[0]
    return pc_va + 5 + disp


def decode_jcc_target(data: bytes | bytearray, off: int, pc_va: int) -> tuple[int, int, int] | None:
    """Decode `7x cb` (2B) or `0F 8x cd` (6B) branch; return `(cc, insn_len, target_va)`."""
    b0 = data[off]
    if 0x70 <= b0 <= 0x7F:
        disp = struct.unpack_from("<b", data, off + 1)[0]
        return b0 & 0xF, 2, pc_va + 2 + disp
    if b0 == 0x0F and 0x80 <= data[off + 1] <= 0x8F:
        disp = struct.unpack_from("<i", data, off + 2)[0]
        return data[off + 1] & 0xF, 6, pc_va + 6 + disp
    return None


def find_all(data: bytes | bytearray, needle: bytes, bounds: tuple[int, int]) -> list[int]:
    """Find every overlapping match of `needle` inside `[start, end)`."""
    lo, hi = bounds
    hits: list[int] = []
    pos = lo
    while True:
        idx = data.find(needle, pos, hi)
        if idx < 0:
            return hits
        hits.append(idx)
        pos = idx + 1


def find_calls_to(
    data: bytes | bytearray, pe: PEInfo, bounds: tuple[int, int], target_va: int
) -> list[int]:
    """Find file offsets of every 5-byte `E8 rel32` calling `target_va` inside `[lo, hi)`."""
    if disasm.HAS_ICED_X86:
        return disasm.find_calls_semantic(data, pe, bounds, target_va)
    lo, hi = bounds
    hits: list[int] = []
    pos = lo
    while pos < hi - 4:
        idx = data.find(b"\xE8", pos, hi - 4)
        if idx < 0:
            break
        pc_va = pe.off_to_va(idx)
        disp = struct.unpack_from("<i", data, idx + 1)[0]
        if pc_va + 5 + disp == target_va:
            hits.append(idx)
        pos = idx + 1
    return hits


def find_unique_anchor(
    data: bytes | bytearray, bounds: tuple[int, int], needle: bytes, label: str
) -> int:
    """Locate `needle` inside `[bounds[0], bounds[1])`, requiring exactly 1 hit."""
    hits = find_all(data, needle, bounds)
    if len(hits) != 1:
        raise RuntimeError(f"Expected 1 match for {label}, found {len(hits)}")
    return hits[0]


def recoverable(data: bytes | bytearray, off: int, patched: bytes) -> bytes | None:
    """Return existing bytes if not yet patched; None when already holding `patched`."""
    cur = bytes(data[off : off + len(patched)])
    return None if cur == patched else cur


def go_frame_size(data: bytes | bytearray, bounds: tuple[int, int], pe: PEInfo | None = None) -> int:
    """Return the `sub rsp, imm` frame allocation in bytes from a Go function prologue."""
    if disasm.HAS_ICED_X86:
        lo, hi = bounds[0], min(bounds[1], bounds[0] + 0x40)
        start_va = pe.off_to_va(lo) if pe is not None else (0x140000000 + lo)
        for insn in disasm.Decoder(64, bytes(data[lo:hi]), ip=start_va):
            if (
                insn.mnemonic == disasm.Mnemonic.SUB
                and insn.op0_kind == disasm.OpKind.REGISTER
                and insn.op0_register == disasm.Register.RSP
                and disasm.is_imm_op(insn.op1_kind)
            ):
                return int(insn.immediate(1))
        raise RuntimeError(f"Could not locate Go `sub rsp` prologue in {hex(bounds[0])}..{hex(bounds[1])}")
    lo, hi = bounds[0], min(bounds[1], bounds[0] + 0x40)
    idx8 = data.find(b"\x48\x83\xec", lo, hi)
    idx32 = data.find(b"\x48\x81\xec", lo, hi)
    if idx8 >= 0 and (idx32 < 0 or idx8 < idx32):
        return data[idx8 + 3]
    if idx32 >= 0 and idx32 + 7 <= hi:
        return struct.unpack_from("<I", data, idx32 + 3)[0]
    raise RuntimeError(f"Could not locate Go `sub rsp` prologue in {hex(bounds[0])}..{hex(bounds[1])}")


def find_rip_leas(
    data: bytes | bytearray, pe: PEInfo, bounds: tuple[int, int]
) -> list[tuple[int, int, int, int]]:
    """Find 7-byte RIP-relative `lea reg, [rip+disp32]` inside `bounds`, returning `(off, rex, modrm, target_va)`."""
    if disasm.HAS_ICED_X86:
        return disasm.find_rip_leas_semantic(data, pe, bounds)
    lo, hi = bounds
    hits: list[tuple[int, int, int, int]] = []
    for off in range(lo, hi - 6):
        rex = data[off]
        if rex in (0x48, 0x4C) and data[off + 1] == 0x8D:
            modrm = data[off + 2]
            if (modrm & 0xC7) == 0x05:
                disp = struct.unpack_from("<i", data, off + 3)[0]
                hits.append((off, rex, modrm, pe.off_to_va(off + 7) + disp))
    return hits


def encode_rip_lea(pc_va: int, target_va: int, rex: int, modrm: int) -> bytes:
    """Encode 7-byte RIP-relative `lea reg, [rip+disp32]`."""
    disp = target_va - (pc_va + 7)
    return bytes([rex, 0x8D, modrm]) + struct.pack("<i", disp)


def assemble_x64(base_va: int, ops: list) -> bytes:
    """Minimal two-pass assembler supporting byte chunks and rel8/rel32 label fixups."""
    labels: dict[str, int] = {}
    offset = 0
    for item in ops:
        if isinstance(item, str):
            if not item.startswith("."):
                raise ValueError(f"Labels must start with '.', got {item!r}")
            labels[item] = offset
        elif isinstance(item, (bytes, bytearray)):
            offset += len(item)
        elif isinstance(item, tuple) and len(item) in (2, 3):
            kind = item[0]
            if kind in ("jmp8", "jcc8"):
                offset += 2
            elif kind in ("jmp32", "call32"):
                offset += 5
            elif kind == "lea64":
                offset += 7
            elif kind == "jcc32":
                offset += 6
            elif kind == "rip_mem":
                offset += len(item[1]) + 4
            else:
                raise ValueError(f"Unknown op tuple {item!r}")
        else:
            raise ValueError(f"Unsupported op element {item!r}")

    buf = bytearray()
    for item in ops:
        if isinstance(item, str):
            continue
        if isinstance(item, (bytes, bytearray)):
            buf += item
            continue
        kind = item[0]
        cur_va = base_va + len(buf)
        target_va = labels[item[-1]] + base_va if isinstance(item[-1], str) else int(item[-1])
        if kind == "jmp8":
            disp = target_va - (cur_va + 2)
            buf += b"\xeb" + struct.pack("<b", disp)
        elif kind == "jcc8":
            cc = item[1]
            disp = target_va - (cur_va + 2)
            buf += bytes([0x70 | (cc & 0xF)]) + struct.pack("<b", disp)
        elif kind == "jmp32":
            disp = target_va - (cur_va + 5)
            buf += b"\xe9" + struct.pack("<i", disp)
        elif kind == "call32":
            disp = target_va - (cur_va + 5)
            buf += b"\xe8" + struct.pack("<i", disp)
        elif kind == "jcc32":
            cc = item[1]
            disp = target_va - (cur_va + 6)
            buf += bytes([0x0F, 0x80 | (cc & 0xF)]) + struct.pack("<i", disp)
        elif kind == "lea64":
            rex, modrm = item[1]
            disp = target_va - (cur_va + 7)
            buf += bytes([rex, 0x8D, modrm]) + struct.pack("<i", disp)
        elif kind == "rip_mem":
            prefix = item[1]
            disp = target_va - (cur_va + len(prefix) + 4)
            buf += prefix + struct.pack("<i", disp)
    assert len(buf) == offset
    return bytes(buf)
