"""Optional `iced-x86` semantic x86-64 disassembly, decoding, and encoding helpers.

When `iced-x86` is installed, resolvers can locate Go instructions semantically
(independent of register allocation or NOP padding) and produce Go-symbol / `.rdata`
annotated disassembly for CI diagnostics. When absent, `HAS_ICED_X86` is `False`
and callers automatically fall back to pure-stdlib byte matchers.
"""

from __future__ import annotations

import struct
from typing import Any

from .pe import PEInfo

try:
    from iced_x86 import (
        Code,
        Decoder,
        Encoder,
        Formatter,
        FormatterSyntax,
        Instruction,
        Mnemonic,
        OpKind,
        Register,
    )

    HAS_ICED_X86 = True
except ImportError:
    Code = None  # type: ignore[assignment]
    Decoder = None  # type: ignore[assignment]
    Encoder = None  # type: ignore[assignment]
    Formatter = None  # type: ignore[assignment]
    FormatterSyntax = None  # type: ignore[assignment]
    Instruction = None  # type: ignore[assignment]
    Mnemonic = None  # type: ignore[assignment]
    OpKind = None  # type: ignore[assignment]
    Register = None  # type: ignore[assignment]
    HAS_ICED_X86 = False

_VA_SYM_CACHE: dict[tuple[int, int, int], dict[int, str]] = {}

_IMM_OPKINDS = (
    (
        OpKind.IMMEDIATE8,
        OpKind.IMMEDIATE8_2ND,
        OpKind.IMMEDIATE16,
        OpKind.IMMEDIATE32,
        OpKind.IMMEDIATE64,
        OpKind.IMMEDIATE8TO16,
        OpKind.IMMEDIATE8TO32,
        OpKind.IMMEDIATE8TO64,
        OpKind.IMMEDIATE32TO64,
    )
    if HAS_ICED_X86
    else ()
)

GPR8_REGS: tuple[int, ...] = (
    (
        Register.AL,
        Register.CL,
        Register.DL,
        Register.BL,
        Register.SPL,
        Register.BPL,
        Register.SIL,
        Register.DIL,
        Register.R8L,
        Register.R9L,
        Register.R10L,
        Register.R11L,
        Register.R12L,
        Register.R13L,
        Register.R14L,
        Register.R15L,
    )
    if HAS_ICED_X86
    else ()
)

GPR32_REGS: tuple[int, ...] = (
    (
        Register.EAX,
        Register.ECX,
        Register.EDX,
        Register.EBX,
        Register.ESP,
        Register.EBP,
        Register.ESI,
        Register.EDI,
        Register.R8D,
        Register.R9D,
        Register.R10D,
        Register.R11D,
        Register.R12D,
        Register.R13D,
        Register.R14D,
        Register.R15D,
    )
    if HAS_ICED_X86
    else ()
)

GPR64_REGS: tuple[int, ...] = (
    (
        Register.RAX,
        Register.RCX,
        Register.RDX,
        Register.RBX,
        Register.RSP,
        Register.RBP,
        Register.RSI,
        Register.RDI,
        Register.R8,
        Register.R9,
        Register.R10,
        Register.R11,
        Register.R12,
        Register.R13,
        Register.R14,
        Register.R15,
    )
    if HAS_ICED_X86
    else ()
)


def build_va_to_symbol_map(data: bytes | bytearray, pe: PEInfo) -> dict[int, str]:
    """Build `{entry_va: go_symbol_name}` from `pclntab` for annotated disassembly."""
    if pe.nfunc <= 0:
        return {}
    key = (len(data), pe.pclntab_va, pe.nfunc)
    cached = _VA_SYM_CACHE.get(key)
    if cached is not None:
        return cached

    ftab = pe.functab_base
    fnames = pe.funcname_base
    text_va_base = pe.text_va
    sym_map: dict[int, str] = {}
    for i in range(pe.nfunc):
        entry_off, info_off = struct.unpack_from("<II", data, ftab + i * 8)
        name_rel = struct.unpack_from("<i", data, ftab + info_off + 4)[0]
        n_start = fnames + name_rel
        n_end = data.find(b"\x00", n_start)
        if n_end > n_start:
            sym_map[text_va_base + entry_off] = bytes(data[n_start:n_end]).decode("utf-8", "replace")
    _VA_SYM_CACHE[key] = sym_map
    return sym_map


def try_read_rdata_preview(
    data: bytes | bytearray, pe: PEInfo, va: int, *, max_len: int = 48
) -> str | None:
    """Best-effort printable string preview if `va` points into `.rdata`."""
    rdata = pe.sections.get(".rdata")
    if rdata is None:
        return None
    if not (rdata.va <= va < rdata.va + rdata.raw_size):
        return None
    off = rdata.raw_ptr + (va - rdata.va)
    chunk = bytes(data[off : min(off + max_len, rdata.raw_ptr + rdata.raw_size)])
    if not chunk:
        return None
    chars: list[str] = []
    for b in chunk:
        if b == 0:
            break
        if 0x20 <= b <= 0x7E or b in (0x09, 0x0A):
            chars.append(chr(b))
        else:
            break
    if len(chars) < 3:
        return None
    text = "".join(chars)
    if len(text) == max_len:
        text += "..."
    return text


def is_imm_op(kind: int) -> bool:
    return kind in _IMM_OPKINDS


def is_nop_insn(insn: Any) -> bool:
    return HAS_ICED_X86 and insn.mnemonic in (Mnemonic.NOP, Mnemonic.FNOP)


def decode_function(
    data: bytes | bytearray, pe: PEInfo, bounds: tuple[int, int]
) -> list[tuple[int, Any]]:
    """Decode x86-64 instructions in `[bounds[0], bounds[1])`, returning `(file_off, Instruction)`."""
    if not HAS_ICED_X86:
        raise RuntimeError("iced-x86 is not installed")
    lo, hi = bounds
    start_va = pe.off_to_va(lo)
    decoder = Decoder(64, bytes(data[lo:hi]), ip=start_va)
    return [(lo + (insn.ip - start_va), insn) for insn in decoder]


def find_calls_semantic(
    data: bytes | bytearray, pe: PEInfo, bounds: tuple[int, int], target_va: int
) -> list[int]:
    """Decode instructions in `bounds` and return offsets of `CALL` targeting `target_va`."""
    out: list[int] = []
    for off, insn in decode_function(data, pe, bounds):
        if insn.mnemonic == Mnemonic.CALL and insn.op0_kind == OpKind.NEAR_BRANCH64:
            if insn.near_branch_target == target_va:
                out.append(off)
    return out


def find_rip_leas_semantic(
    data: bytes | bytearray, pe: PEInfo, bounds: tuple[int, int]
) -> list[tuple[int, int, int, int]]:
    """Decode 7-byte RIP-relative `LEA r64, [rip+disp32]`, returning `(off, rex, modrm, target_va)`."""
    hits: list[tuple[int, int, int, int]] = []
    for off, insn in decode_function(data, pe, bounds):
        if (
            insn.mnemonic == Mnemonic.LEA
            and insn.op1_kind == OpKind.MEMORY
            and insn.memory_base == Register.RIP
            and len(insn) == 7
            and data[off] in (0x48, 0x4C)
        ):
            hits.append((off, data[off], data[off + 2], insn.memory_displacement))
    return hits


def go_frame_size_semantic(
    data: bytes | bytearray, pe: PEInfo, bounds: tuple[int, int]
) -> int:
    """Decode Go function prologue to read `SUB RSP, imm` frame size."""
    lo, hi = bounds[0], min(bounds[1], bounds[0] + 0x40)
    for _, insn in decode_function(data, pe, (lo, hi)):
        if (
            insn.mnemonic == Mnemonic.SUB
            and insn.op0_kind == OpKind.REGISTER
            and insn.op0_register == Register.RSP
            and is_imm_op(insn.op1_kind)
        ):
            return int(insn.immediate(1))
    raise RuntimeError(f"Could not locate Go `sub rsp` prologue in {hex(bounds[0])}..{hex(bounds[1])}")


def encode_mov_r32_r32(dst_reg: int, src_reg: int, ip_va: int) -> bytes:
    """Encode `mov dst32, src32` using `iced-x86`."""
    if not HAS_ICED_X86:
        raise RuntimeError("iced-x86 is not installed")
    enc = Encoder(64)
    enc.encode(Instruction.create_reg_reg(Code.MOV_RM32_R32, dst_reg, src_reg), ip_va)
    return bytes(enc.take_buffer())


def encode_xor_r32_r32(dst_reg: int, ip_va: int) -> bytes:
    """Encode `xor reg32, reg32` using `iced-x86`."""
    if not HAS_ICED_X86:
        raise RuntimeError("iced-x86 is not installed")
    enc = Encoder(64)
    enc.encode(Instruction.create_reg_reg(Code.XOR_RM32_R32, dst_reg, dst_reg), ip_va)
    return bytes(enc.take_buffer())


def format_annotated_disassembly(
    data: bytes | bytearray,
    pe: PEInfo,
    bounds: tuple[int, int],
    *,
    max_lines: int = 50,
    sym_map: dict[int, str] | None = None,
) -> str:
    """Format Intel x86-64 disassembly with `; <go symbol>` and `; rdata=<str>` annotations."""
    if not HAS_ICED_X86:
        raise RuntimeError("iced-x86 is not installed")
    insns = decode_function(data, pe, bounds)
    if not insns:
        return "  (empty instruction range)"
    formatter = Formatter(FormatterSyntax.INTEL)
    syms = sym_map if sym_map is not None else build_va_to_symbol_map(data, pe)
    lines: list[str] = []
    for _, insn in insns[:max_lines]:
        text = formatter.format(insn)
        comment = ""
        if insn.mnemonic in (Mnemonic.CALL, Mnemonic.JMP) and insn.op0_kind in (
            OpKind.NEAR_BRANCH64,
            OpKind.NEAR_BRANCH32,
        ):
            target_sym = syms.get(insn.near_branch_target)
            if target_sym:
                comment = f"  ; {target_sym}"
        elif insn.mnemonic == Mnemonic.LEA and insn.op1_kind == OpKind.MEMORY and insn.memory_base == Register.RIP:
            tva = insn.memory_displacement
            preview = try_read_rdata_preview(data, pe, tva)
            if preview is not None:
                comment = f"  ; rdata={preview!r}"
            elif tva in syms:
                comment = f"  ; {syms[tva]}"
        lines.append(f"  {insn.ip:016x}: {text}{comment}")
    if len(insns) > max_lines:
        lines.append(f"  ... ({len(insns) - max_lines} more instructions truncated)")
    return "\n".join(lines)
