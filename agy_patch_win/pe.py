"""Windows PE32+ container, Go `pclntab` / `firstmoduledata` / `abi.StructType` inspection."""

from __future__ import annotations

import hashlib
import pathlib
import struct
from typing import NamedTuple

PE_MACHINE_AMD64 = 0x8664
GOPCLN_MAGIC_120 = 0xFFFFFFF1


class PESection(NamedTuple):
    name: str
    va: int
    vsize: int
    raw_ptr: int
    raw_size: int


class PEInfo(NamedTuple):
    image_base: int
    opt_off: int
    cert_dir_off: int
    cert_dir_size: int
    checksum_off: int
    sections: dict[str, PESection]
    section_list: tuple[PESection, ...]
    pclntab_off: int
    pclntab_va: int
    nfunc: int
    text_va: int
    funcname_base: int
    functab_base: int
    noptrbss_lo: int
    noptrbss_hi: int
    types_va: int
    etypes_va: int

    def va_to_off(self, va: int) -> int:
        """Convert a PE virtual address to a file offset."""
        for sec in self.section_list:
            span = max(sec.vsize, sec.raw_size)
            if sec.va <= va < sec.va + span:
                off = sec.raw_ptr + (va - sec.va)
                if off < sec.raw_ptr + sec.raw_size:
                    return off
                break
        raise RuntimeError(f"VA {hex(va)} is not mapped inside any raw PE section")

    def off_to_va(self, off: int) -> int:
        """Convert a file offset to a PE virtual address."""
        for sec in self.section_list:
            if sec.raw_ptr <= off < sec.raw_ptr + sec.raw_size:
                return sec.va + (off - sec.raw_ptr)
        raise RuntimeError(f"File offset {hex(off)} is not inside any PE section")

    def try_va_to_off(self, va: int) -> int | None:
        """Convert a PE virtual address to a file offset, or return None if unmapped."""
        for sec in self.section_list:
            span = max(sec.vsize, sec.raw_size)
            if sec.va <= va < sec.va + span:
                off = sec.raw_ptr + (va - sec.va)
                if off < sec.raw_ptr + sec.raw_size:
                    return off
                return None
        return None

    def try_off_to_va(self, off: int) -> int | None:
        """Convert a file offset to a PE virtual address, or return None if outside sections."""
        for sec in self.section_list:
            if sec.raw_ptr <= off < sec.raw_ptr + sec.raw_size:
                return sec.va + (off - sec.raw_ptr)
        return None

    def section(self, name: str) -> PESection:
        """Return the named PE section or raise RuntimeError."""
        sec = self.sections.get(name)
        if sec is None:
            raise RuntimeError(f"Missing PE section {name!r}")
        return sec

    def text_tail_cave(self, data: bytes | bytearray) -> tuple[int, int]:
        """Return `(start_off, end_off)` of trailing zero/`int3` padding in `.text`."""
        sec = self.section(".text")
        end = sec.raw_ptr + sec.raw_size
        pos = end - 1
        while pos >= sec.raw_ptr and data[pos] in (0x00, 0xCC):
            pos -= 1
        start = (pos + 1 + 15) & ~0xF
        if start > end:
            start = end
        return start, end


def parse_pe(data: bytes | bytearray) -> PEInfo:
    """Parse PE32+ headers, section table, Go `pclntab`, and `runtime.firstmoduledata`."""
    if len(data) < 0x100 or data[:2] != b"MZ":
        raise RuntimeError("Not a valid PE executable (missing MZ header)")
    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    if pe_off + 24 > len(data) or data[pe_off : pe_off + 4] != b"PE\x00\x00":
        raise RuntimeError("Not a valid PE executable (missing PE signature)")

    machine, num_sec = struct.unpack_from("<HH", data, pe_off + 4)
    if machine != PE_MACHINE_AMD64:
        raise RuntimeError(f"Unsupported PE machine {hex(machine)}; expected x86-64 (0x8664)")
    opt_size = struct.unpack_from("<H", data, pe_off + 20)[0]
    opt_off = pe_off + 24
    magic = struct.unpack_from("<H", data, opt_off)[0]
    if magic != 0x20B:
        raise RuntimeError(f"Unsupported OptionalHeader magic {hex(magic)}; expected PE32+ (0x20b)")

    image_base = struct.unpack_from("<Q", data, opt_off + 24)[0]
    checksum_off = opt_off + 64
    cert_dir_va, cert_dir_sz = struct.unpack_from("<II", data, opt_off + 112 + 4 * 8)

    sec_off = opt_off + opt_size
    sections: dict[str, PESection] = {}
    section_list: list[PESection] = []
    for idx in range(num_sec):
        off = sec_off + idx * 40
        raw_name = bytes(data[off : off + 8]).rstrip(b"\x00").decode("latin1")
        vsize, vaddr, rsize, rptr = struct.unpack_from("<IIII", data, off + 8)
        sec = PESection(raw_name, image_base + vaddr, vsize, rptr, rsize)
        sections[raw_name] = sec
        section_list.append(sec)

    rdata = sections.get(".rdata")
    text_sec = sections.get(".text")
    data_sec = sections.get(".data")
    if rdata is None or text_sec is None or data_sec is None:
        raise RuntimeError("PE missing required .text/.rdata/.data sections")

    pcln_magic = struct.pack("<IBBBB", GOPCLN_MAGIC_120, 0, 0, 1, 8)
    pcln_off = -1
    pos = rdata.raw_ptr
    rdata_end = rdata.raw_ptr + rdata.raw_size
    while pos < rdata_end:
        idx = data.find(pcln_magic, pos, rdata_end)
        if idx == -1:
            break
        nfunc, _, hdr_text_start, funcname_off, _, _, _, functab_off = struct.unpack_from(
            "<QQQQQQQQ", data, idx + 8
        )
        if 1000 < nfunc < 500000 and funcname_off < rdata.raw_size and functab_off < rdata.raw_size:
            pcln_off = idx
            break
        pos = idx + 1
    if pcln_off < 0:
        raise RuntimeError("Go 1.20+ pclntab (0xFFFFFFF1) not found in .rdata")

    pcln_va = rdata.va + (pcln_off - rdata.raw_ptr)
    text_va = hdr_text_start if hdr_text_start else text_sec.va
    funcname_base = pcln_off + funcname_off
    functab_base = pcln_off + functab_off

    # Locate runtime.firstmoduledata in .data by scanning for pcHeader pointer == pcln_va.
    fmd_off = data.find(struct.pack("<Q", pcln_va), data_sec.raw_ptr, data_sec.raw_ptr + data_sec.raw_size)
    if fmd_off < 0:
        raise RuntimeError("Go runtime.firstmoduledata not found in .data")
    noptrbss_lo, noptrbss_hi = struct.unpack_from("<QQ", data, fmd_off + 0xF0)
    types_va, _, etypes_va = struct.unpack_from("<QQQ", data, fmd_off + 0x128)
    if not (rdata.va <= types_va < etypes_va <= rdata.va + max(rdata.vsize, rdata.raw_size)):
        raise RuntimeError(f"Unexpected Go types range {hex(types_va)}..{hex(etypes_va)}")
    if not (noptrbss_lo < noptrbss_hi):
        raise RuntimeError(f"Unexpected Go noptrbss range {hex(noptrbss_lo)}..{hex(noptrbss_hi)}")

    return PEInfo(
        image_base=image_base,
        opt_off=opt_off,
        cert_dir_off=cert_dir_va,
        cert_dir_size=cert_dir_sz,
        checksum_off=checksum_off,
        sections=sections,
        section_list=tuple(section_list),
        pclntab_off=pcln_off,
        pclntab_va=pcln_va,
        nfunc=nfunc,
        text_va=text_va,
        funcname_base=funcname_base,
        functab_base=functab_base,
        noptrbss_lo=noptrbss_lo,
        noptrbss_hi=noptrbss_hi,
        types_va=types_va,
        etypes_va=etypes_va,
    )


def _read_abi_name(data: bytes | bytearray, off: int) -> tuple[int, str, str | None]:
    """Decode a Go 1.17+ `internal/abi.Name` record at `off`."""
    flags = data[off]
    pos = off + 1

    def read_varint(p: int) -> tuple[int, int]:
        val, shift = 0, 0
        while True:
            b = data[p]
            p += 1
            val |= (b & 0x7F) << shift
            if not (b & 0x80):
                return val, p
            shift += 7

    nlen, pos = read_varint(pos)
    name = bytes(data[pos : pos + nlen]).decode("utf-8", "replace")
    pos += nlen
    tag: str | None = None
    if flags & 0x02:
        tlen, pos = read_varint(pos)
        tag = bytes(data[pos : pos + tlen]).decode("utf-8", "replace")
    return flags, name, tag


def go_type_descriptor(data: bytes | bytearray, pe: PEInfo, name: str) -> int:
    """Return file offset of the zero-size struct type whose `abi.Type.Str` equals `name`."""
    t_lo = pe.va_to_off(pe.types_va)
    t_hi = pe.va_to_off(pe.etypes_va)
    raw = name.encode("utf-8")
    found: list[int] = []
    pos = t_lo
    while True:
        idx = data.find(raw, pos, t_hi)
        if idx < 0:
            break
        pos = idx + 1
        if idx >= 2 and data[idx - 1] == len(raw):
            rec_va = pe.off_to_va(idx - 2)
            name_off = struct.pack("<i", rec_va - pe.types_va)
            p2 = t_lo
            while True:
                hit = data.find(name_off, p2, t_hi)
                if hit < 0:
                    break
                p2 = hit + 1
                desc = hit - 40
                if desc >= t_lo and desc % 8 == 0:
                    sz = struct.unpack_from("<Q", data, desc)[0]
                    kind = data[desc + 23] & 0x1F
                    if sz == 0 and kind == 25:
                        found.append(desc)
    if len(found) != 1:
        raise RuntimeError(f"Expected one zero-size struct type named {name}, found {len(found)}")
    return found[0]


def go_struct_type(
    data: bytes | bytearray, pe: PEInfo, star_name: str
) -> tuple[int, int, int, list[tuple[int, str, int, int, int]]]:
    """Locate Go `abi.StructType` named `star_name`; return `(desc_off, size, ptrbytes, fields)`."""
    t_lo = pe.va_to_off(pe.types_va)
    t_hi = pe.va_to_off(pe.etypes_va)
    raw = star_name.encode("utf-8")
    matches: list[tuple[int, int, int]] = []
    pos = t_lo
    while True:
        idx = data.find(raw, pos, t_hi)
        if idx < 0:
            break
        pos = idx + 1
        if idx >= 2 and data[idx - 1] == len(raw):
            rec_va = pe.off_to_va(idx - 2)
            noff = struct.pack("<i", rec_va - pe.types_va)
            p2 = t_lo
            while True:
                hit = data.find(noff, p2, t_hi)
                if hit < 0:
                    break
                p2 = hit + 1
                desc = hit - 40
                if desc >= t_lo and desc % 8 == 0:
                    sz, ptrb, _, tflag, _, _, kind = struct.unpack_from("<QQIBBBB", data, desc)
                    if (kind & 0x1F) == 25 and (tflag & 0x02):
                        matches.append((desc, sz, ptrb))
    if len(matches) != 1:
        raise RuntimeError(f"Expected one struct type {star_name}, found {len(matches)}")
    desc, sz, ptrb = matches[0]
    _, fptr_va, flen, _ = struct.unpack_from("<QQQQ", data, desc + 48)
    foff = pe.va_to_off(fptr_va)
    fields: list[tuple[int, str, int, int, int]] = []
    for idx in range(flen):
        slot_off = foff + idx * 24
        fn_va, ft_va, byte_off = struct.unpack_from("<QQQ", data, slot_off)
        _, fnm, _ = _read_abi_name(data, pe.va_to_off(fn_va))
        fields.append((slot_off, fnm, fn_va, ft_va, byte_off))
    return desc, sz, ptrb, fields


def go_struct_field_offsets(
    data: bytes | bytearray, pe: PEInfo, star_name: str
) -> tuple[int, dict[str, int]]:
    """Return `(size, {field_name: byte_offset})` for Go `abi.StructType` `star_name`."""
    _, size, _, fields = go_struct_type(data, pe, star_name)
    return size, {name: byte_off for _, name, _, _, byte_off in fields}


def strip_authenticode_and_checksum(buf: bytearray, pe: PEInfo) -> bool:
    """Clear Authenticode Certificate Table and PE OptionalHeader CheckSum after patching."""
    changed = False
    if pe.cert_dir_off or pe.cert_dir_size:
        struct.pack_into("<II", buf, pe.opt_off + 112 + 4 * 8, 0, 0)
        if pe.cert_dir_size > 0 and pe.cert_dir_off + pe.cert_dir_size == len(buf):
            del buf[pe.cert_dir_off:]
        changed = True
    if struct.unpack_from("<I", buf, pe.checksum_off)[0] != 0:
        struct.pack_into("<I", buf, pe.checksum_off, 0)
        changed = True
    return changed


def expand_section_vsize(buf: bytearray, pe: PEInfo, name: str, max_file_off: int) -> None:
    """Ensure section `name`'s VirtualSize covers `max_file_off` (clamped by SizeOfRawData)."""
    sec = pe.section(name)
    needed_vsize = max_file_off - sec.raw_ptr
    if needed_vsize <= sec.vsize:
        return
    if needed_vsize > sec.raw_size:
        raise RuntimeError(f"Section {name} VirtualSize {hex(needed_vsize)} exceeds raw size {hex(sec.raw_size)}")
    pe_off = struct.unpack_from("<I", buf, 0x3C)[0]
    num_sec = struct.unpack_from("<H", buf, pe_off + 6)[0]
    opt_size = struct.unpack_from("<H", buf, pe_off + 20)[0]
    sec_off = pe_off + 24 + opt_size
    for idx in range(num_sec):
        o = sec_off + idx * 40
        sec_nm = bytes(buf[o : o + 8]).rstrip(b"\x00").decode("latin1")
        if sec_nm == name:
            struct.pack_into("<I", buf, o + 8, needed_vsize)
            return


def sha256_file(path: pathlib.Path) -> str:
    """Return lowercase hex SHA-256 of `path`."""
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while chunk := fh.read(1 << 20):
            h.update(chunk)
    return h.hexdigest()
