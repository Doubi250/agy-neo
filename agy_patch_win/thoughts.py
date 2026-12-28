"""Windows x86-64 chain-of-thought rendering, live thinking, thought grouping, and thought-block resolvers."""

from __future__ import annotations

import struct

from .pe import PEInfo, go_struct_field_offsets
from .pending import _gemini_fill
from .x64 import (
    PatchSite,
    assemble_x64,
    decode_rel32,
    encode_call_rel32,
    encode_jcc_rel32,
    encode_jmp_rel8,
    encode_jmp_rel32,
    find_all,
    find_calls_to,
    find_rip_leas,
    nops,
    recoverable,
)

from agy_patch.thoughts import THOUGHT_MARK


def _find_step_content_s8(data: bytes | bytearray, pe: PEInfo, sc: tuple[int, int]) -> tuple[int, int, int]:
    """Locate `stepContent`'s expanded CoT test right after `"Thought Process"`.

    Returns `(s8_je_off, span_off, exp_slot)`.
    """
    hits: list[int] = []
    for off, rex, modrm, tva in find_rip_leas(data, pe, sc):
        if rex == 0x48 and modrm == 0x05 and off >= sc[0] + 5 and data[off - 5 : off] == b"\xbb\x0f\x00\x00\x00":
            toff = pe.try_va_to_off(tva)
            if toff is not None and data[toff : toff + 15] == b"Thought Process":
                hits.append(off - 5)
    if len(hits) != 1:
        raise RuntimeError(f"stepContent: expected 1 expanded CoT test after `Thought Process`, found {len(hits)}")
    s8_lea = hits[0]
    if data[s8_lea + 12 : s8_lea + 16] != b"\x0f\xb6\x8c\x24":
        raise RuntimeError("stepContent: expected `movzx ecx, byte ptr [rsp+exp_slot]` after `Thought Process`")
    exp_slot = struct.unpack_from("<I", data, s8_lea + 16)[0]
    je_idx = data.find(b"\x84\xc9\x0f\x84", s8_lea + 20, s8_lea + 44)
    if je_idx < 0:
        raise RuntimeError("stepContent: expected `test cl, cl; je span` after `Thought Process`")
    s8_je_off = je_idx + 2
    span_off = s8_je_off + 6 + struct.unpack_from("<i", data, s8_je_off + 2)[0]
    return s8_je_off, span_off, exp_slot


def _resolve_thought_grouping_sites(
    data: bytes | bytearray, pe: PEInfo, funcs: dict[str, tuple[int, int]]
) -> tuple[PatchSite, ...]:
    """Sites #52a-#52c: thoughts are never folded into tool groups."""
    up = funcs["canUpgradeTrailingThought"][0]
    ret_false = b"\x31\xc0\xc3"
    if data[up : up + 3] != ret_false and data[up : up + 2] not in (b"\x4c\x8d", b"\x49\x3b"):
        raise RuntimeError("canUpgradeTrailingThoughtToToolGroup: unexpected prologue")

    fl = funcs["findLastToolGroup"]
    high_pat = b"\x41\x81\x39high"
    high_hits: list[tuple[int, int]] = []
    for o in find_all(data, high_pat, fl):
        if o < fl[0] + 6:
            continue
        # Skip optional 1-2B alignment NOP (`90` or `66 90`) between `cmp dword [r9], "high"` and `jne rel8`.
        jne_pos = o + 7
        if data[jne_pos : jne_pos + 2] == b"\x66\x90":
            jne_pos += 2
        elif data[jne_pos] == 0x90:
            jne_pos += 1
        if jne_pos + 5 > fl[1] or data[jne_pos] != 0x75:
            continue
        after_jne = jne_pos + 2
        # Distinguish the PlannerResponse/thought check from the second `high` item-copy check:
        # - v1.6.4+: `cmp rbx, r15` (`4c 39 fb`) reloading `CortexStep.Step` interface
        # - <= v1.6.2: `mov rbx, [rbx]` (`48 8b 1b`)
        if data[after_jne : after_jne + 3] not in (b"\x4c\x39\xfb", b"\x48\x8b\x1b"):
            continue
        h_off = o - 6
        h_patched = encode_jmp_rel8(pe.off_to_va(h_off), pe.off_to_va(after_jne)) + nops(4)
        if data[h_off : h_off + 5] == b"\x49\x83\xfa\x04\x75" or data[h_off : h_off + 6] == h_patched:
            high_hits.append((h_off, after_jne))
    if len(high_hits) != 1:
        raise RuntimeError(f"findLastToolGroupAbsIdx: expected 1 `high` verbosity check, found {len(high_hits)}")
    high_off, high_after_jne = high_hits[0]
    high_patched = encode_jmp_rel8(pe.off_to_va(high_off), pe.off_to_va(high_after_jne)) + nops(4)

    cm = funcs["canMergeConsecutiveThoughts"]
    it_calls = find_calls_to(data, pe, cm, pe.off_to_va(funcs["isThoughtOnlyGroup"][0]))
    if len(it_calls) != 1:
        raise RuntimeError(f"canMergeConsecutiveThoughts: expected 1 isThoughtOnlyGroup call, found {len(it_calls)}")
    c = it_calls[0]
    if data[c + 5 : c + 8] != b"\x84\xc0\x75":
        raise RuntimeError("canMergeConsecutiveThoughts: expected `test al, al; jne` after isThoughtOnlyGroup")
    m = c + 9
    if data[m + 8 : m + 13] != b"\x48\x83\xf9\x06\x75":
        raise RuntimeError("canMergeConsecutiveThoughts: expected `cmp rcx, 6; jne` for `medium` check")
    if data[m : m + 4] != b"\x48\x8b\x8c\x24" and not (data[m] == 0xEB and data[m + 2 : m + 8] == nops(6)):
        raise RuntimeError("canMergeConsecutiveThoughts: unexpected bytes before `cmp rcx, 6`")
    no_off = (m + 14) + struct.unpack_from("<b", data, m + 13)[0]
    m_patched = encode_jmp_rel8(pe.off_to_va(m), pe.off_to_va(no_off)) + nops(6)

    return (
        PatchSite(
            "thought-grouping",
            "store.canUpgradeTrailingThoughtToToolGroup -> never (tool calls do not absorb preceding thought)",
            pe.off_to_va(up),
            up,
            recoverable(data, up, ret_false),
            ret_false,
        ),
        PatchSite(
            "thought-grouping",
            "store.findLastToolGroupAbsIdx -> thought stops tool-group scan at every verbosity",
            pe.off_to_va(high_off),
            high_off,
            recoverable(data, high_off, high_patched),
            high_patched,
        ),
        PatchSite(
            "thought-grouping",
            "store.canMergeConsecutiveThoughts -> thoughts never join preceding tool group",
            pe.off_to_va(m),
            m,
            recoverable(data, m, m_patched),
            m_patched,
        ),
    )


def _find_style_copy_region(
    data: bytes | bytearray,
    pe: PEInfo,
    funcs: dict[str, tuple[int, int]],
    lo: int,
    hi: int,
    stock_prefix: bytes,
    label: str,
) -> tuple[int, int, int]:
    """Locate inline `Style` copy `[copy_start : copy_end)` before `call styleRender`."""
    srs = find_calls_to(data, pe, (lo, hi), pe.off_to_va(funcs["styleRender"][0]))
    if len(srs) != 1:
        raise RuntimeError(f"{label}: expected 1 style.Render call, found {len(srs)}")
    sr = srs[0]
    mov_idx = data.rfind(b"\xbb\x01\x00\x00\x00\x89\xd9", lo, sr)
    lea_idx = data.rfind(b"\x48\x8d\x84\x24", lo, mov_idx if mov_idx >= 0 else sr)
    if mov_idx < 0 or lea_idx < 0:
        raise RuntimeError(f"{label}: could not locate pre-Render `Style` receiver setup")
    copy_end = lea_idx
    patched_prefix = b"\x48\x89\xe7\x48\x8d\xb4\x24"
    s_stock = data.rfind(stock_prefix, lo, copy_end)
    s_patch = data.rfind(patched_prefix, lo, copy_end)
    if s_stock >= 0 and (s_patch < 0 or s_stock > s_patch):
        copy_start = s_stock
    elif s_patch >= 0:
        copy_start = s_patch
    else:
        raise RuntimeError(f"{label}: could not locate inline `Style` copy start")
    src_disp32 = struct.unpack_from("<I", data, copy_start + 7)[0]
    return copy_start, copy_end, src_disp32


def _resolve_cot_sites(
    data: bytes | bytearray, pe: PEInfo, funcs: dict[str, tuple[int, int]]
) -> tuple[PatchSite, ...]:
    """Sites #9-#11 & #23: `∴ Thought...`, flush-left Faint+Italic CoT paragraphs, and `\\n\\n` collapse."""
    style_size, style_fields = go_struct_field_offsets(data, pe, "*lipgloss.Style")
    if style_size % 8 != 0:
        raise RuntimeError(f"Unexpected non-qword lipgloss.Style size {style_size}")
    style_qwords = style_size // 8
    props_off = style_fields["props"]
    attrs_off = style_fields["attrs"]
    _, _, at, _ = _gemini_fill(pe, funcs)
    nl3_va = at[b"\n\n\n"]
    sc = funcs["stepContent"]
    s8_je_off, span_off, _ = _find_step_content_s8(data, pe, sc)

    # 9. stepContent -> mutate "▾" (e2 96 be) to "∴" (e2 88 b4) during Style copy
    c9_start, c9_end, src9 = _find_style_copy_region(
        data, pe, funcs, s8_je_off, span_off, b"\x48\x89\xe1\x48\x8d\x94\x24", "stepContent Site 9"
    )
    c9_room = c9_end - c9_start
    c9_core = (
        b"\x48\x89\xe7"
        + b"\x48\x8d\xb4\x24" + struct.pack("<I", src9)
        + b"\xb9" + struct.pack("<I", style_qwords)
        + b"\xf3\x48\xa5"
        + b"\x66\xc7\x40\x01\x88\xb4"
    )
    if len(c9_core) > c9_room:
        raise RuntimeError(f"stepContent Site 9 ({len(c9_core)}B) exceeds {c9_room}B")
    s9_patched = c9_core + nops(c9_room - len(c9_core))

    # 10 & 11. thoughtBodyRows -> omit 2-space prefix & style with Faint + Italic (0x22)
    tbr = funcs["thoughtBodyRows"]
    cats = find_calls_to(data, pe, tbr, pe.off_to_va(funcs["concatstring2"][0]))
    if len(cats) != 1:
        raise RuntimeError(f"thoughtBodyRows: expected 1 concatstring2 call, found {len(cats)}")
    cat = cats[0]
    s10_off = cat - 5
    s10_stock = b"\xb9\x02\x00\x00\x00"
    s10_patched = b"\x31\xc9\x90\x90\x90"
    if data[s10_off : s10_off + 5] not in (s10_stock, s10_patched):
        raise RuntimeError("thoughtBodyRows: unexpected 2-space indent load before concatstring2")

    c11_start, c11_end, src11 = _find_style_copy_region(
        data, pe, funcs, cat + 5, tbr[1], b"\x48\x89\xe2\x4c\x8d\x84\x24", "thoughtBodyRows Site 11"
    )
    c11_room = c11_end - c11_start
    set_props = (
        b"\x48\xc7\x04\x24\x22\x00\x00\x00"
        if props_off == 0
        else bytes([0x48, 0xC7, 0x44, 0x24, props_off]) + struct.pack("<I", 0x22)
    )
    set_attrs = (
        b"\x48\xc7\x04\x24\x22\x00\x00\x00"
        if attrs_off == 0
        else bytes([0x48, 0xC7, 0x44, 0x24, attrs_off]) + struct.pack("<I", 0x22)
    )
    c11_core = (
        b"\x48\x89\xe7"
        + b"\x48\x8d\xb4\x24" + struct.pack("<I", src11)
        + b"\xb9" + struct.pack("<I", style_qwords)
        + b"\xf3\x48\xa5"
        + set_props
        + set_attrs
    )
    if len(c11_core) > c11_room:
        raise RuntimeError(f"thoughtBodyRows Site 11 ({len(c11_core)}B) exceeds {c11_room}B")
    s11_patched = c11_core + nops(c11_room - len(c11_core))

    # 23. stripMarkdownFormatting -> collapse "\n\n\n" -> "\n\n" twice before trailing "*" replacement
    smf = funcs["stripMarkdownFormatting"]
    sr_va = pe.off_to_va(funcs["stringsReplace"][0])
    sr_calls = find_calls_to(data, pe, smf, sr_va)
    if len(sr_calls) != 3:
        raise RuntimeError(f"stripMarkdownFormatting: expected 3 strings.Replace calls, found {len(sr_calls)}")
    s23_start = data.find(b"\x48\x8d\x0d", smf[0], sr_calls[0])
    s23_end = data.rfind(b"\x48\x8d\x0d", sr_calls[1] + 5, sr_calls[2])
    if s23_start < 0 or s23_end < 0:
        raise RuntimeError("stripMarkdownFormatting: could not locate strings.Replace argument LEAs")
    s23_room = s23_end - s23_start
    one_replace = [
        ("lea64", (0x48, 0x0D), nl3_va),
        b"\xbf\x03\x00\x00\x00",
        b"\x48\x89\xce",
        b"\x44\x8d\x47\xff",
        b"\x49\x83\xc9\xff",
        ("call32", sr_va),
    ]
    s23_core = assemble_x64(pe.off_to_va(s23_start), one_replace + one_replace)
    if len(s23_core) > s23_room:
        raise RuntimeError(f"stripMarkdownFormatting Site 23 ({len(s23_core)}B) exceeds {s23_room}B")
    s23_patched = s23_core + nops(s23_room - len(s23_core))

    return (
        PatchSite(
            "cot-rendering",
            "render.stepContent -> mutate CoT header `▾ Thought...` to `∴ Thought...`",
            pe.off_to_va(c9_start),
            c9_start,
            recoverable(data, c9_start, s9_patched),
            s9_patched,
        ),
        PatchSite(
            "cot-rendering",
            "render.thoughtBodyRows -> omit 2-space leading indent on CoT body paragraphs",
            pe.off_to_va(s10_off),
            s10_off,
            s10_stock,
            s10_patched,
        ),
        PatchSite(
            "cot-rendering",
            "render.thoughtBodyRows -> style CoT body paragraphs with Faint + Italic (\\x1b[2;3m)",
            pe.off_to_va(c11_start),
            c11_start,
            recoverable(data, c11_start, s11_patched),
            s11_patched,
        ),
        PatchSite(
            "cot-rendering",
            "render.stripMarkdownFormatting -> collapse CoT `\\n\\n\\n` to `\\n\\n` (1 empty line between paragraphs)",
            pe.off_to_va(s23_start),
            s23_start,
            recoverable(data, s23_start, s23_patched),
            s23_patched,
        ),
    )


def _resolve_live_thinking_sites(
    data: bytes | bytearray, pe: PEInfo, funcs: dict[str, tuple[int, int]]
) -> tuple[PatchSite, ...]:
    """Sites #51a-#51g: live running thought in conversation with `∴ ` prefix and Thinking activity label."""
    fl = funcs["dripFlush"]
    cuts = find_calls_to(data, pe, fl, pe.off_to_va(funcs["cutAtRuneBoundary"][0]))
    logs = find_calls_to(data, pe, fl, pe.off_to_va(funcs["logCtxlogf"][0]))
    if len(cuts) != 1 or len(logs) != 1:
        raise RuntimeError("textDrip.flush: expected 1 cutAtRuneBoundary and 1 log.ctxlogf call")
    c, log_end = cuts[0], logs[0] + 5

    p_idx = data.find(b"\x48\x39\x42\x28\x0f\x8c", c + 5, c + 0x40)
    jle_idx = data.find(b"\x49\x39\xf8\x0f\x8e", c + 5, c + 0x50)
    je_idx = data.find(b"\x48\x85\xf6\x0f\x84", c + 5, c + 0x70)
    gate_idx = data.find(b"\x48\x83\x7e\x28\x00\x0f\x84", c + 5, logs[0])
    if p_idx < 0 or jle_idx < 0 or je_idx < 0 or gate_idx < 0:
        raise RuntimeError("textDrip.flush: unexpected layout after cutAtRuneBoundary")
    partial_off = p_idx + 10 + struct.unpack_from("<i", data, p_idx + 6)[0]
    jle_off, je_off = jle_idx + 3, je_idx + 3
    gate = gate_idx + 11
    cave = gate + 5
    mark_va = pe.off_to_va(cave + 14)

    t1 = jle_off + 6 + struct.unpack_from("<i", data, jle_off + 2)[0]
    t2 = je_off + 6 + struct.unpack_from("<i", data, je_off + 2)[0]
    if t1 == cave:
        exit_va = decode_rel32(data, cave + 9, pe.off_to_va(cave + 9), 0xE9)
        if exit_va is None:
            raise RuntimeError("textDrip.flush: missing exit jmp in cave")
        exit_off = pe.va_to_off(exit_va)
    elif t1 == t2:
        exit_off = t1
    else:
        raise RuntimeError("textDrip.flush: jle and je targets diverge")

    jle_patched = encode_jcc_rel32(pe.off_to_va(jle_off), pe.off_to_va(cave), 0xE)
    je_patched = encode_jcc_rel32(pe.off_to_va(je_off), pe.off_to_va(cave), 0x4)
    gate_blob = assemble_x64(
        pe.off_to_va(gate),
        [
            ("jmp32", pe.off_to_va(log_end)),
            b"\x48\x85\xc0",
            ("jcc32", 0x4, pe.off_to_va(partial_off)),
            ("jmp32", pe.off_to_va(exit_off)),
            THOUGHT_MARK,
        ],
    )
    if gate + len(gate_blob) > log_end:
        raise RuntimeError(f"textDrip.flush cave ({len(gate_blob)}B) exceeds dead log block ({log_end - gate}B)")

    # 51d-51e. stepContent live running line
    sc = funcs["stepContent"]
    r_calls = find_calls_to(data, pe, sc, pe.off_to_va(funcs["RenderRunningLight"][0]))
    if len(r_calls) != 1:
        raise RuntimeError(f"stepContent: expected 1 RenderRunningLight call, found {len(r_calls)}")
    r = r_calls[0]
    if data[r + 5 : r + 9] != b"\x48\x89\x84\x24" or data[r + 13 : r + 17] != b"\x48\x89\x9c\x24":
        raise RuntimeError("stepContent: unexpected snippet spills after RenderRunningLight")
    lit_ptr_slot = struct.unpack_from("<I", data, r + 9)[0]
    lit_len_slot = struct.unpack_from("<I", data, r + 17)[0]
    s51d_off = r + 21
    s51d_room = 32
    if data[s51d_off + s51d_room : s51d_off + s51d_room + 3] != b"\x48\x89\xe1":
        raise RuntimeError("stepContent: expected `mov rcx, rsp` after live line suffix load")
    if data[s51d_off + 8 : s51d_off + 12] == b"\x48\x89\x8c\x24" and data[s51d_off + 24 : s51d_off + 28] == b"\x48\x89\x8c\x24":
        render_len_slot = struct.unpack_from("<I", data, s51d_off + 12)[0]
        render_ptr_slot = struct.unpack_from("<I", data, s51d_off + 28)[0]
    elif data[s51d_off : s51d_off + 4] == b"\x48\xc7\x84\x24" and data[s51d_off + 19 : s51d_off + 23] == b"\x48\x89\x8c\x24":
        render_len_slot = struct.unpack_from("<I", data, s51d_off + 4)[0]
        render_ptr_slot = struct.unpack_from("<I", data, s51d_off + 23)[0]
    else:
        raise RuntimeError("stepContent: could not locate live-line suffix stack slots")
    s51d_code = assemble_x64(
        pe.off_to_va(s51d_off),
        [
            b"\x48\xc7\x84\x24" + struct.pack("<II", render_len_slot, len(THOUGHT_MARK)),
            ("lea64", (0x48, 0x0D), mark_va),
            b"\x48\x89\x8c\x24" + struct.pack("<I", render_ptr_slot),
            nops(5),
        ],
    )
    assert len(s51d_code) == s51d_room

    srs = find_calls_to(data, pe, (s51d_off + s51d_room, s51d_off + 0x100), pe.off_to_va(funcs["styleRender"][0]))
    cats = find_calls_to(data, pe, (s51d_off + s51d_room, s51d_off + 0x100), pe.off_to_va(funcs["concatstring2"][0]))
    if len(srs) != 1 or len(cats) != 1 or cats[0] - (srs[0] + 5) != 24:
        raise RuntimeError("stepContent: live line Render -> concatstring2 shape changed")
    s51e_off = srs[0] + 5
    s51e_code = (
        b"\x48\x89\xd9"
        + b"\x48\x89\xc3"
        + b"\x48\x8b\xbc\x24" + struct.pack("<I", lit_ptr_slot)
        + b"\x48\x8b\xb4\x24" + struct.pack("<I", lit_len_slot)
        + b"\x31\xc0"
    )
    assert len(s51e_code) == 24

    # 51f. activityCandidate Thinking test skips deriveThinkingTitle
    ac = funcs["activityCandidate"]
    three_hits = [
        o + 4 for o in find_all(data, b"\x48\x83\xf8\x03", ac)
        if data[o + 4] in (0x75, 0xEB)
        and (nxt := o + 6 + struct.unpack_from("<b", data, o + 5)[0])
        and (data[nxt : nxt + 4] == b"\x48\x83\xf8\x04" or data[nxt] == 0xE9)
    ]
    if len(three_hits) != 1:
        raise RuntimeError(f"activityCandidate: expected 1 Thinking state test, found {len(three_hits)}")
    s51f_off = three_hits[0]

    # 51g. isInFlightThinkingOnly -> false
    inf = funcs["isInFlightThinkingOnly"][0]
    ret_false = b"\x31\xc0\xc3"
    if data[inf : inf + 3] != ret_false and data[inf : inf + 2] not in (b"\x4c\x8d", b"\x49\x3b"):
        raise RuntimeError("isInFlightThinkingOnly: unexpected prologue")

    return (
        PatchSite(
            "live-thinking",
            "store.(*textDrip).flush -> no next step jumps to empty-answer check",
            pe.off_to_va(jle_off),
            jle_off,
            recoverable(data, jle_off, jle_patched),
            jle_patched,
        ),
        PatchSite(
            "live-thinking",
            "store.(*textDrip).flush -> nil next step jumps to empty-answer check",
            pe.off_to_va(je_off),
            je_off,
            recoverable(data, je_off, je_patched),
            je_patched,
        ),
        PatchSite(
            "live-thinking",
            "store.(*textDrip).flush -> skip verbose log and hand over live thinking step when answer is empty",
            pe.off_to_va(gate),
            gate,
            recoverable(data, gate, gate_blob),
            gate_blob,
        ),
        PatchSite(
            "live-thinking",
            "render.stepContent -> live running thought leads with `∴ `, without `(8s)`",
            pe.off_to_va(s51d_off),
            s51d_off,
            recoverable(data, s51d_off, s51d_code),
            s51d_code,
        ),
        PatchSite(
            "live-thinking",
            "render.stepContent -> swap concatstring2 args (`∴ ` mark before snippet)",
            pe.off_to_va(s51e_off),
            s51e_off,
            recoverable(data, s51e_off, s51e_code),
            s51e_code,
        ),
        PatchSite(
            "live-thinking",
            "model.(*ConversationModel).activityCandidate -> Thinking shows activity label, not thought snippet",
            pe.off_to_va(s51f_off),
            s51f_off,
            b"\x75",
            b"\xeb",
        ),
        PatchSite(
            "live-thinking",
            "render.isInFlightThinkingOnly -> false (keep live thoughts visible while running)",
            pe.off_to_va(inf),
            inf,
            recoverable(data, inf, ret_false),
            ret_false,
        ),
    )


def _resolve_thought_block_sites(
    data: bytes | bytearray, pe: PEInfo, funcs: dict[str, tuple[int, int]]
) -> tuple[PatchSite, ...]:
    """Sites #53c-#53e & #54a-#54i: orthogonal `/thinking` x `/verbosity` collapsed/expanded thought blocks."""
    sc = funcs["stepContent"]
    s8_je_off, span_off, exp_slot = _find_step_content_s8(data, pe, sc)
    sites: list[PatchSite] = []

    def add_site(name: str, off: int, patched: bytes, orig: bytes | None = None) -> None:
        sites.append(PatchSite("thought-block", name, pe.off_to_va(off), off, recoverable(data, off, patched) if orig is None else orig, patched))

    # 1. live_exp (`movzx r9d, byte ptr [rsp+exp_slot]` ... `test r9b, r9b; je one_liner`)
    le_loads = find_all(data, b"\x44\x0f\xb6\x8c\x24" + struct.pack("<I", exp_slot), (sc[0], s8_je_off))
    if len(le_loads) != 1:
        raise RuntimeError(f"stepContent: expected 1 live expanded load, found {len(le_loads)}")
    t_idx = data.find(b"\x45\x84\xc9\x0f\x84", le_loads[0] + 9, le_loads[0] + 24)
    if t_idx < 0:
        raise RuntimeError("stepContent: missing `test r9b, r9b; je` in live CoT branch")
    live_exp_off = t_idx + 9

    # 2. bail (`cmp edx, 0xb; jne` inside full CoT branch)
    b_hits = find_all(data, b"\x83\xfa\x0b\x75", (live_exp_off, s8_je_off))
    if len(b_hits) != 1:
        raise RuntimeError(f"stepContent: expected 1 running-step bail in full CoT branch, found {len(b_hits)}")
    bail_off = b_hits[0] + 5

    # 3. CoT block join (`stringsJoin` .. `concatstring3`) + `body_off`
    sj_calls = find_calls_to(data, pe, (s8_je_off, span_off), pe.off_to_va(funcs["stringsJoin"][0]))
    if len(sj_calls) != 1:
        raise RuntimeError(f"stepContent: expected 1 strings.Join in CoT block, found {len(sj_calls)}")
    j_off = sj_calls[0]
    c3_calls = find_calls_to(data, pe, (j_off + 5, min(span_off, j_off + 0x40)), pe.off_to_va(funcs["concatstring3"][0]))
    if len(c3_calls) != 1 or c3_calls[0] - (j_off + 5) != 36:
        raise RuntimeError("stepContent: CoT block strings.Join -> concatstring3 shape changed")
    c3_off = c3_calls[0]
    j_tail = j_off + 5
    nl_leas = [x for x in find_rip_leas(data, pe, (j_tail, c3_off)) if x[1] == 0x48 and x[2] == 0x3D]
    if len(nl_leas) != 1:
        raise RuntimeError("stepContent: missing newline LEA before CoT concatstring3")
    nl_va = nl_leas[0][3]
    if data[j_tail : j_tail + 4] == b"\x48\x8b\x8c\x24":
        hdr_len_slot = struct.unpack_from("<I", data, j_tail + 4)[0]
        ptr_idx = data.rfind(b"\x48\x8b\x9c\x24", j_tail, c3_off)
        if ptr_idx < 0:
            raise RuntimeError("stepContent: missing stock hdr_ptr load before concatstring3")
        hdr_ptr_slot = struct.unpack_from("<I", data, ptr_idx + 4)[0]
    elif data[j_tail : j_tail + 6] == b"\x48\x89\xd9\x48\x89\xc3":
        r8_idx = data.find(b"\x4c\x8b\x84\x24", j_tail, c3_off)
        r9_idx = data.find(b"\x4c\x8b\x8c\x24", j_tail, c3_off)
        if r8_idx < 0 or r9_idx < 0:
            raise RuntimeError("stepContent: missing patched hdr_ptr/hdr_len loads before concatstring3")
        hdr_ptr_slot = struct.unpack_from("<I", data, r8_idx + 4)[0]
        hdr_len_slot = struct.unpack_from("<I", data, r9_idx + 4)[0]
    else:
        raise RuntimeError("stepContent: unexpected bytes after CoT strings.Join")

    store_pat = b"\x48\x89\x84\x24" + struct.pack("<I", hdr_ptr_slot) + b"\x48\x89\x9c\x24" + struct.pack("<I", hdr_len_slot)
    body_hits = find_all(data, store_pat, (s8_je_off, j_off))
    if len(body_hits) != 1:
        raise RuntimeError(f"stepContent: expected 1 header spill before thoughtBodyRows, found {len(body_hits)}")
    body_off = body_hits[0] + 16

    # 4. Token-count test (`tok_at`, `tok_off`, `plain_off`, `tok_slot`)
    durs = find_calls_to(data, pe, (bail_off, s8_je_off), pe.off_to_va(funcs["fmtDuration"][0]))
    if len(durs) != 2:
        raise RuntimeError(f"stepContent: expected 2 fmtDuration calls in CoT header, found {len(durs)}")
    tok_off, plain_off = durs[0], durs[1]
    tok_at = tok_off - 17
    if data[tok_off + 21 : tok_off + 25] != b"\x48\x8b\x84\x24":
        raise RuntimeError("stepContent: expected `mov rax, [rsp+tok_slot]` after tok fmtDuration")
    tok_slot = struct.unpack_from("<I", data, tok_off + 25)[0]

    # 5. Collapsed header `fmt.Sprintf` -> `concatstring2`
    sp_va = pe.off_to_va(funcs["fmtSprintf"][0])
    cat2_va = pe.off_to_va(funcs["concatstring2"][0])
    hdr_calls = [
        c for c in find_calls_to(data, pe, (span_off, span_off + 0x90), sp_va) + find_calls_to(data, pe, (span_off, span_off + 0x90), cat2_va)
    ]
    if len(hdr_calls) != 1 or hdr_calls[0] - span_off < 0x60:
        raise RuntimeError("stepContent: unexpected collapsed CoT header call layout")
    hdr_call = hdr_calls[0]

    span_va = pe.off_to_va(span_off)
    collapsed = assemble_x64(
        span_va,
        [
            b"\x48\x89\xc7\x48\x89\xde",                     # mov rdi, rax; mov rsi, rbx (a1 = header)
            ("lea64", (0x48, 0x1D), ".c_mark"),              # lea rbx, [rip -> "∴ "] (a0.ptr)
            b"\xb9\x04\x00\x00\x00",                         # mov ecx, 4 (a0.len)
            b"\x31\xc0",                                     # xor eax, eax (buf = nil)
            ("jmp32", pe.off_to_va(hdr_call)),
            ".c_mark",
            THOUGHT_MARK,
            nops(3),
        ],
    )
    assert len(collapsed) == 0x20

    tokens = assemble_x64(
        span_va + 0x20,
        [
            b"\x80\xbc\x24" + struct.pack("<I", exp_slot) + b"\x00",    # cmp byte ptr [rsp+exp_slot], 0
            ("jcc32", 0x4, pe.off_to_va(plain_off)),                     # je plain_off
            b"\x48\x83\xbc\x24" + struct.pack("<I", tok_slot) + b"\x00", # cmp qword ptr [rsp+tok_slot], 0
            ("jcc32", 0x4, pe.off_to_va(plain_off)),                     # je plain_off
            ("jmp32", pe.off_to_va(tok_off)),
            nops(2),
        ],
    )
    assert len(tokens) == 0x24

    bail_body = assemble_x64(
        span_va + 0x44,
        [
            b"\x31\xc0",                                     # xor eax, eax
            b"\x48\x89\x84\x24" + struct.pack("<I", hdr_ptr_slot),
            b"\x48\x89\x84\x24" + struct.pack("<I", hdr_len_slot),
            ("jmp32", pe.off_to_va(body_off)),
        ],
    )
    assert len(bail_body) == 23

    j_swapped = assemble_x64(
        pe.off_to_va(j_tail),
        [
            b"\x48\x89\xd9\x48\x89\xc3",                     # mov rcx, rbx; mov rbx, rax (body -> a0)
            ("lea64", (0x48, 0x3D), nl_va),                  # lea rdi, [rip -> "\n"] (a1.ptr)
            b"\xbe\x01\x00\x00\x00",                         # mov esi, 1 (a1.len)
            b"\x4c\x8b\x84\x24" + struct.pack("<I", hdr_ptr_slot),
            b"\x4c\x8b\x8c\x24" + struct.pack("<I", hdr_len_slot),
            b"\x31\xc0",
        ],
    )
    assert len(j_swapped) == 36

    # 6. Collapsed snippet around `collapsedThinkingSnippet`
    cs_calls = find_calls_to(data, pe, sc, pe.off_to_va(funcs["collapsedThinkingSnippet"][0]))
    if len(cs_calls) != 1:
        raise RuntimeError(f"stepContent: expected 1 collapsedThinkingSnippet call, found {len(cs_calls)}")
    cs = cs_calls[0]
    snip_target_off = cs - 24
    ha_hits = [
        o + 3 for o in range(max(hdr_call, cs - 0x90), cs - 24)
        if data[o : o + 3] == b"\x48\x85\xc9"
        and data[o + 3] in (0x74, 0xEB)
        and o + 5 + struct.unpack_from("<b", data, o + 4)[0] == snip_target_off
    ]
    if len(ha_hits) != 1:
        raise RuntimeError(f"stepContent: expected 1 answer gate before collapsedThinkingSnippet, found {len(ha_hits)}")
    has_answer_off = ha_hits[0]

    cat2_after = find_calls_to(data, pe, (cs + 5, cs + 0x50), cat2_va)
    cat3_after = find_calls_to(data, pe, (cs + 5, cs + 0x100), pe.off_to_va(funcs["concatstring3"][0]))
    if len(cat2_after) != 1 or len(cat3_after) != 1:
        raise RuntimeError("stepContent: unexpected collapsed snippet concatstring layout")
    ind_hits = find_all(data, b"\xb9\x02\x00\x00\x00", (cs + 5, cat2_after[0])) + find_all(data, b"\x31\xc9\x90\x90\x90", (cs + 5, cat2_after[0]))
    nl_hits = find_all(data, b"\xbe\x01\x00\x00\x00", (cat3_after[0] - 25, cat3_after[0])) + find_all(data, b"\x31\xf6\x90\x90\x90", (cat3_after[0] - 25, cat3_after[0]))
    if len(ind_hits) != 1 or len(nl_hits) != 1:
        raise RuntimeError(f"stepContent: expected 1 indent and 1 newline len site, found ind={len(ind_hits)} nl={len(nl_hits)}")

    add_site("render.stepContent -> running thought in full branch skips header straight to body", bail_off, encode_jmp_rel32(pe.off_to_va(bail_off), span_va + 0x44))
    add_site("render.stepContent -> CoT block renders body then `∴ Thought for` line", j_tail, j_swapped)
    add_site("render.stepContent -> expanded running thought uses headerless full block", live_exp_off, encode_jmp_rel32(pe.off_to_va(live_exp_off), span_va + 0x44))
    add_site("render.stepContent -> collapsed thought header is `∴ <header>`", span_off, collapsed)
    add_site("render.stepContent -> collapsed header Sprintf becomes concatstring2", hdr_call, encode_call_rel32(pe.off_to_va(hdr_call), cat2_va))
    add_site("render.stepContent -> CoT header checks expanded before formatting token count", tok_at, encode_jmp_rel32(pe.off_to_va(tok_at), span_va + 0x20) + nops(12))
    add_site("render.stepContent -> collapsed thoughts omit token count; expanded keep it", span_off + 0x20, tokens)
    add_site("render.stepContent -> headerless full-thought trampoline", span_off + 0x44, bail_body)
    add_site("render.stepContent -> collapsed snippet omits 2-space indent", ind_hits[0], b"\x31\xc9\x90\x90\x90", b"\xb9\x02\x00\x00\x00")
    add_site("render.stepContent -> collapsed snippet joins header on same line", nl_hits[0], b"\x31\xf6\x90\x90\x90", b"\xbe\x01\x00\x00\x00")
    add_site("render.stepContent -> collapsed thought keeps snippet beside an answer", has_answer_off, b"\xeb", b"\x74")

    # 7. collapsedThinkingSnippet -> width reserve -24 & ` (<first line>)`
    cts = funcs["collapsedThinkingSnippet"]
    w_hits = find_all(data, b"\x48\x83\xc1\xfe", (cts[0], cts[0] + 0x30)) + find_all(data, b"\x48\x83\xc1\xe8", (cts[0], cts[0] + 0x30))
    if len(w_hits) != 1:
        raise RuntimeError(f"collapsedThinkingSnippet: expected 1 width reserve site, found {len(w_hits)}")
    width_off = w_hits[0] + 3

    ts_calls = find_calls_to(data, pe, cts, pe.off_to_va(funcs["stringsTrimSpace"][0]))
    if len(ts_calls) < 1:
        raise RuntimeError("collapsedThinkingSnippet: missing initial strings.TrimSpace call")
    ts_call = ts_calls[0]
    if data[ts_call - 5 : ts_call - 1] != b"\x48\x89\x54\x24":
        raise RuntimeError("collapsedThinkingSnippet: expected width spill before TrimSpace")
    width_slot = data[ts_call - 1]
    snip_start = ts_call + 15
    ms_spill = data.find(b"\x48\x89\x44\x24\x08\x48\x89\x5c\x24\x10\x48\x89\x4c\x24\x18", snip_start, cts[1])
    if ms_spill < 0:
        raise RuntimeError("collapsedThinkingSnippet: missing morestack spill anchor")
    snip_end = ms_spill - 6
    snip_room = snip_end - snip_start

    snip_core = assemble_x64(
        pe.off_to_va(snip_start),
        [
            b"\x31\xc9",
            ".nl_loop",
            b"\x48\x39\xd9",
            ("jcc8", 0x4, ".nl_done"),
            b"\x80\x3c\x08\x0a",
            ("jcc8", 0x4, ".nl_done"),
            b"\x48\xff\xc1",
            ("jmp8", ".nl_loop"),
            ".nl_done",
            b"\x48\x89\xcb",
            ("call32", pe.off_to_va(funcs["stripMarkdownFormatting"][0])),
            ("call32", pe.off_to_va(funcs["collapseWhitespace"][0])),
            b"\x48\x8b\x4c\x24" + bytes([width_slot]),
            ("call32", pe.off_to_va(funcs["fitDetailText"][0])),
            b"\x48\x85\xdb",
            ("jcc8", 0x4, ".ret"),
            b"\x48\x89\xc7\x48\x89\xde",
            ("lea64", (0x48, 0x1D), ".parens"),
            b"\xb9\x02\x00\x00\x00",
            b"\x4c\x8d\x43\x02",
            b"\x41\xb9\x01\x00\x00\x00",
            b"\x31\xc0",
            ("call32", pe.off_to_va(funcs["concatstring3"][0])),
            ".ret",
            b"\xc9\xc3",
            ".parens",
            b" ()\x00",
        ],
    )
    if len(snip_core) > snip_room:
        raise RuntimeError(f"collapsedThinkingSnippet ({len(snip_core)}B) exceeds {snip_room}B")
    snip_patched = snip_core + nops(snip_room - len(snip_core))

    add_site("render.collapsedThinkingSnippet -> reserve width for `∴ Thought for Ns (` header", width_off, b"\xe8", b"\xfe")
    add_site("render.collapsedThinkingSnippet -> ` (<first line>)` instead of trailing paragraph", snip_start, snip_patched)

    return tuple(sites)
