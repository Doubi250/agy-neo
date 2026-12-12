"""Windows x86-64 resolver for native `modelapiccpa.(*keepAlives)` keepalive & telemetry."""

from __future__ import annotations

import struct

from . import disasm
from .pe import PEInfo, go_struct_type, go_type_descriptor
from .x64 import (
    NOP,
    PatchSite,
    assemble_x64 as _assemble_x64,
    decode_jcc_target,
    decode_rel32,
    encode_call_rel32,
    encode_jmp_rel8,
    encode_jmp_rel32,
    find_all,
    find_calls_to,
    find_rip_leas,
    nops,
)


def _locate_gateway_guard(
    data: bytes | bytearray, pe: PEInfo, fn_bounds: tuple[int, int], set_role_va: int
) -> tuple[int, bytes | None, bytes]:
    """Find `test reg, reg; je skip_clear` (or already-patched `jmp skip_clear`) after setToolResultRoleToUser."""
    calls = find_calls_to(data, pe, fn_bounds, set_role_va)
    if len(calls) != 1:
        raise RuntimeError(f"gateway fn: expected 1 setToolResultRoleToUser call, found {len(calls)}")
    scan_lo = calls[0] + 5
    scan_hi = min(fn_bounds[1], scan_lo + 0x20)
    if disasm.HAS_ICED_X86:
        non_nop = [(off, insn) for off, insn in disasm.decode_function(data, pe, (scan_lo, scan_hi)) if not disasm.is_nop_insn(insn)]
        for i in range(len(non_nop) - 1):
            off0, ins0 = non_nop[i]
            off1, ins1 = non_nop[i + 1]
            if (
                ins0.mnemonic == disasm.Mnemonic.TEST
                and ins0.op0_kind == disasm.OpKind.REGISTER
                and ins0.op1_kind == disasm.OpKind.REGISTER
                and ins0.op0_register == ins0.op1_register
                and ins0.op0_register in disasm.GPR64_REGS
                and ins1.mnemonic == disasm.Mnemonic.JE
                and len(ins1) == 2
                and off1 == off0 + len(ins0)
            ):
                next_va = pe.off_to_va(off1 + 2)
                rel = ins1.near_branch_target - next_va
                if 0x0A <= rel <= 0x45:
                    span = len(ins0) + len(ins1)
                    orig = bytes(data[off0 : off0 + span])
                    patched = encode_jmp_rel8(pe.off_to_va(off0), ins1.near_branch_target) + nops(span - 2)
                    return off0, orig, patched
        for off0, ins0 in non_nop:
            if ins0.mnemonic == disasm.Mnemonic.JMP and len(ins0) == 2 and data[off0 + 2 : off0 + 5] == nops(3):
                next_va = pe.off_to_va(off0 + 2)
                rel = ins0.near_branch_target - next_va
                if 0x0D <= rel <= 0x48:
                    return off0, None, bytes(data[off0 : off0 + 5])
        raise RuntimeError("gateway fn: could not locate SessionId guard after setToolResultRoleToUser (iced-x86)")
    # Stock: `mov rcx, [rsp+disp32]` (8B) or `mov rcx, ...` then `48 85 c9 74 <disp8>` (5B)
    for off in range(scan_lo, scan_hi - 5):
        if data[off : off + 4] == b"\x48\x85\xc9\x74":
            rel = struct.unpack_from("<b", data, off + 4)[0]
            if 0x0A <= rel <= 0x45:
                orig = bytes(data[off : off + 5])
                target_va = pe.off_to_va(off + 5 + rel)
                patched = encode_jmp_rel8(pe.off_to_va(off), target_va) + nops(3)
                return off, orig, patched
        if data[off] == 0xEB and data[off + 2 : off + 5] == nops(3):
            rel = struct.unpack_from("<b", data, off + 1)[0]
            if 0x0D <= rel <= 0x48:
                cur = bytes(data[off : off + 5])
                return off, None, cur
    raise RuntimeError("gateway fn: could not locate SessionId guard after setToolResultRoleToUser")


def _extract_placeholder_range(
    data: bytes | bytearray, bounds: tuple[int, int], pe: PEInfo | None = None
) -> tuple[int, int]:
    """Extract placeholder model enum `(base, count)` from `gateway.buildResponseFromAdminModelList`."""
    if disasm.HAS_ICED_X86 and pe is not None:
        non_nop = [(off, insn) for off, insn in disasm.decode_function(data, pe, bounds) if not disasm.is_nop_insn(insn)]
        hits_sem: list[int] = []
        for i in range(len(non_nop) - 1):
            _, ins0 = non_nop[i]
            _, ins1 = non_nop[i + 1]
            if (
                ins0.mnemonic == disasm.Mnemonic.AND
                and ins0.op0_kind == disasm.OpKind.REGISTER
                and ins0.op0_register in disasm.GPR32_REGS
                and disasm.is_imm_op(ins0.op1_kind)
                and int(ins0.immediate(1)) == 0x1F
                and ins1.mnemonic == disasm.Mnemonic.ADD
                and ins1.op0_kind == disasm.OpKind.REGISTER
                and ins1.op0_register == ins0.op0_register
                and disasm.is_imm_op(ins1.op1_kind)
            ):
                base_val = int(ins1.immediate(1))
                if 0 < base_val <= 0xFFFF:
                    hits_sem.append(base_val)
        if len(hits_sem) != 1:
            raise RuntimeError(f"buildResponseFromAdminModelList: expected 1 placeholder range, found {hits_sem}")
        return hits_sem[0], 32
    # Pattern: `and eax/ecx, 0x1f` (83 e0 1f / 83 e1 1f) + `add eax/ecx, <imm32>` (81 c0/c1 <imm32>)
    hits: list[int] = []
    for off in range(bounds[0], bounds[1] - 10):
        if data[off : off + 2] == b"\x83\xe1" and data[off + 2] == 0x1F and data[off + 3 : off + 5] == b"\x81\xc1":
            hits.append(struct.unpack_from("<I", data, off + 5)[0])
        elif data[off : off + 2] == b"\x83\xe0" and data[off + 2] == 0x1F and data[off + 3 : off + 5] == b"\x05":
            hits.append(struct.unpack_from("<I", data, off + 4)[0])
    if len(hits) != 1 or not (0 < hits[0] <= 0xFFFF):
        raise RuntimeError(f"buildResponseFromAdminModelList: expected 1 placeholder range, found {hits}")
    return hits[0], 32


def _locate_halloween_globals(
    data: bytes | bytearray, pe: PEInfo, hi_bounds: tuple[int, int]
) -> tuple[list[int], int, int]:
    """Locate 2 dead `call <init_helper>` + adjacent `.noptrbss` stores in `halloween.init`."""
    if disasm.HAS_ICED_X86:
        non_nop = [(off, insn) for off, insn in disasm.decode_function(data, pe, hi_bounds) if not disasm.is_nop_insn(insn)]
        slots_sem: list[tuple[int, int]] = []
        for i in range(len(non_nop) - 1):
            off0, ins0 = non_nop[i]
            off1, ins1 = non_nop[i + 1]
            is_stock_call = ins0.mnemonic == disasm.Mnemonic.CALL and len(ins0) == 5
            is_patched_zero = (
                ins0.mnemonic == disasm.Mnemonic.XOR
                and ins0.op0_kind == disasm.OpKind.REGISTER
                and ins0.op1_kind == disasm.OpKind.REGISTER
                and ins0.op0_register == disasm.Register.EAX
                and ins0.op1_register == disasm.Register.EAX
                and off1 - off0 == 5
            )
            if (
                (is_stock_call or is_patched_zero)
                and ins1.mnemonic == disasm.Mnemonic.MOV
                and ins1.op0_kind == disasm.OpKind.MEMORY
                and ins1.memory_base == disasm.Register.RIP
                and ins1.op1_kind == disasm.OpKind.REGISTER
                and ins1.op1_register == disasm.Register.RAX
            ):
                gva = ins1.memory_displacement
                if pe.noptrbss_lo <= gva < pe.noptrbss_hi:
                    slots_sem.append((off0, gva))
        if len(slots_sem) != 2 or slots_sem[1][1] != slots_sem[0][1] + 8:
            raise RuntimeError(f"halloween.init: expected 2 adjacent noptrbss stores, found {slots_sem}")
        return [slots_sem[0][0], slots_sem[1][0]], slots_sem[0][1], slots_sem[1][1]
    # Looking for: `call <helper>; mov [rip+disp -> noptrbss], rax` (`e8 <4B>; 48 89 05 <4B>`)
    # Or already patched: `xor eax, eax; nop*3; mov [rip+disp], rax` (`31 c0 90 90 90 48 89 05 <4B>`)
    slots: list[tuple[int, int]] = []
    for off in range(hi_bounds[0], hi_bounds[1] - 12):
        is_stock_call = data[off] == 0xE8
        is_patched_zero = data[off : off + 5] == bytes.fromhex("31c0909090")
        if (is_stock_call or is_patched_zero) and data[off + 5 : off + 8] == b"\x48\x89\x05":
            disp = struct.unpack_from("<i", data, off + 8)[0]
            gva = pe.off_to_va(off + 12) + disp
            if pe.noptrbss_lo <= gva < pe.noptrbss_hi:
                slots.append((off, gva))
    if len(slots) != 2 or slots[1][1] != slots[0][1] + 8:
        raise RuntimeError(f"halloween.init: expected 2 adjacent noptrbss stores, found {slots}")
    return [slots[0][0], slots[1][0]], slots[0][1], slots[1][1]


def _resolve_keepalive_sites(
    data: bytes | bytearray, pe: PEInfo, funcs: dict[str, tuple[int, int]]
) -> tuple[PatchSite, ...]:
    """Unify OAuth + local gateway onto native `keepAlives` and export 52-bit telemetry."""
    sites: list[PatchSite] = []

    # 1. Gateway SessionId preservation
    set_role_va = pe.off_to_va(funcs["setToolResultRoleToUser"][0])
    gw_targets = (
        (("buildGatewayHTTPRequest", "codeassistclient.buildGatewayHTTPRequest"),)
        if "buildGatewayHTTPRequest" in funcs
        else (
            ("StreamGenerateContentFromGateway", "codeassistclient.StreamGenerateContentFromGateway"),
            ("GenerateContentFromGateway", "codeassistclient.GenerateContentFromGateway"),
        )
    )
    for sym_key, label in gw_targets:
        off, orig, patched = _locate_gateway_guard(data, pe, funcs[sym_key], set_role_va)
        sites.append(
            PatchSite(
                "cache-keepalive",
                f"{label} -> preserve SessionId on gateway requests",
                pe.off_to_va(off),
                off,
                orig,
                patched,
            )
        )

    # 2. Subagent + custom gateway model guards inside `keepAlives.beforeRequest`
    br_start, br_end = funcs["keepAlivesBeforeRequest"]
    # Stock pattern after `mapaccess2_faststr("parent_cascade_id")`:
    # `cmp qword ptr [rax+8], 0; je +...` (`48 83 78 08 00 ... 0f 84 <disp32>`)
    # followed by `mov rdx, [rsp+0x108]` (`48 8b 94 24 ...`) and subagent_type check, ending at `test sil, sil; jne early_ret` (`40 84 f6 0f 85 <disp32>`)
    par_marker = bytes.fromhex("4883780800")
    par_hits = [o for o in find_all(data, par_marker, (br_start, min(br_end, br_start + 0x160)))]
    if not par_hits:
        raise RuntimeError("keepAlives.beforeRequest: parent_cascade_id len check not found")
    # Find the `je rel32` shortly after par_hits[0]
    sub_block_start = None
    for off in range(par_hits[0] + 5, par_hits[0] + 16):
        if data[off : off + 2] == b"\x0f\x84":
            sub_block_start = off + 6
            main_flow_off = sub_block_start + struct.unpack_from("<i", data, off + 2)[0]
            break
    if sub_block_start is None:
        raise RuntimeError("keepAlives.beforeRequest: je main_flow after parent_cascade_id not found")
    # Early return target: `test sil, sil; jne early_ret` sits right before `main_flow_off` (`40 84 f6 0f 85 <disp32>`)
    jne_off = main_flow_off - 6
    if data[jne_off - 3 : jne_off + 2] != b"\x40\x84\xf6\x0f\x85":
        raise RuntimeError("keepAlives.beforeRequest: expected test sil, sil; jne early_ret before main_flow")
    sub_early_ret_off = jne_off + 6 + struct.unpack_from("<i", data, jne_off + 2)[0]
    sub_skip_patched = encode_jmp_rel32(pe.off_to_va(sub_block_start), pe.off_to_va(sub_early_ret_off))
    sites.append(
        PatchSite(
            "cache-keepalive",
            "modelapiccpa.(*keepAlives).beforeRequest -> skip keepalive on all subagents",
            pe.off_to_va(sub_block_start),
            sub_block_start,
            None if bytes(data[sub_block_start : sub_block_start + 5]) == sub_skip_patched else bytes(data[sub_block_start : sub_block_start + 5]),
            sub_skip_patched,
        )
    )

    # 2b. Placeholder model guard inside dead subagent_type block (sub_block_start + 8 .. jne_off - 4)
    ph_base, ph_count = _extract_placeholder_range(data, funcs["buildResponseFromAdminModelList"], pe=pe)
    # Find `maxPings <= 0` guard: `mov r8, [rsp+disp32]; (nop); test r8, r8; jle stop_locked`
    # bytes: `4c 8b 84 24 <4B> [66 90] 4d 85 c0 7e <1B>`
    max_pings_anchor = bytes.fromhex("4d85c07e")
    mp_hits = find_all(data, max_pings_anchor, (br_start, br_end))
    if len(mp_hits) != 1:
        raise RuntimeError(f"keepAlives.beforeRequest: expected 1 `test r8, r8; jle`, found {len(mp_hits)}")
    mp_test_off = mp_hits[0]
    resume_off = mp_test_off + 5  # `test r8, r8; jle rel8` is 5 bytes; resume at agentName == "checkpoint" check
    stop_locked_jle_off = resume_off + struct.unpack_from("<b", data, mp_test_off + 4)[0]
    dead_cave_off = (sub_block_start + 8 + 7) & ~0x7
    dead_cave_room = jne_off - 4 - dead_cave_off
    dead_cave_va = pe.off_to_va(dead_cave_off)
    stop_locked_va = pe.off_to_va(stop_locked_jle_off)
    resume_va = pe.off_to_va(resume_off)

    # Walk backward from mp_test_off to stock `4c 8b 84 24 <disp32>` or already-patched `e9 <rel32 -> dead_cave> 90 90 90`
    mp_load_off = None
    for cand in (mp_test_off - 8, mp_test_off - 10, mp_test_off - 9):
        if data[cand : cand + 4] == b"\x4c\x8b\x84\x24":
            mp_load_off = cand
            break
        if data[cand] == 0xE9 and data[cand + 5 : cand + 8] == nops(3):
            if decode_rel32(data, cand, pe.off_to_va(cand), 0xE9) == dead_cave_va:
                mp_load_off = cand
                break
    if mp_load_off is None:
        raise RuntimeError("keepAlives.beforeRequest: expected mov r8, [rsp+disp32] before maxPings<=0 test")

    guard_jump_patched = encode_jmp_rel32(pe.off_to_va(mp_load_off), dead_cave_va) + nops(3)
    if bytes(data[mp_load_off : mp_load_off + 8]) == guard_jump_patched:
        orig_load = bytes(data[dead_cave_off : dead_cave_off + 8])
    else:
        orig_load = bytes(data[mp_load_off : mp_load_off + 8])
    max_pings_sp = struct.unpack_from("<I", orig_load, 4)[0]
    stream_req_sp = max_pings_sp - 8

    dead_cave_code = _assemble_x64(
        dead_cave_va,
        [
            orig_load,  # mov r8, [rsp + max_pings_sp] (8B)
            bytes.fromhex("4d85c0"),  # test r8, r8
            ("jcc32", 0xE, stop_locked_va),  # jle stop_locked_va
            b"\x4c\x8b\x8c\x24" + struct.pack("<I", stream_req_sp),  # mov r9, [rsp + stream_req_sp]
            bytes.fromhex("4d85c9"),  # test r9, r9
            ("jcc32", 0x4, resume_va),  # je resume_va
            bytes.fromhex("458b09"),  # mov r9d, DWORD PTR [r9+0]
            bytes.fromhex("4181e9") + struct.pack("<I", ph_base),  # sub r9d, ph_base
            bytes.fromhex("4183f9") + bytes([ph_count]),  # cmp r9d, ph_count
            ("jcc32", 0x2, stop_locked_va),  # jb stop_locked_va
            ("jmp32", resume_va),
        ],
    )
    if len(dead_cave_code) > dead_cave_room:
        raise RuntimeError(f"beforeRequest dead block ({dead_cave_room}B) too small for {len(dead_cave_code)}B guard")
    sites.append(
        PatchSite(
            "cache-keepalive",
            "modelapiccpa.(*keepAlives).beforeRequest -> jump to custom-gateway model guard",
            pe.off_to_va(mp_load_off),
            mp_load_off,
            orig_load if bytes(data[mp_load_off : mp_load_off + 8]) != guard_jump_patched else None,
            guard_jump_patched,
        )
    )
    sites.append(
        PatchSite(
            "cache-keepalive",
            "modelapiccpa.(*keepAlives).beforeRequest -> skip keepalive on custom placeholder models",
            dead_cave_va,
            dead_cave_off,
            None if bytes(data[dead_cave_off : dead_cave_off + len(dead_cave_code)]) == dead_cave_code else bytes(data[dead_cave_off : dead_cave_off + len(dead_cave_code)]),
            dead_cave_code,
        )
    )

    # 3. NOP `call trimLastBlock` inside `keepAlives.beforeRequest` -> frees trimLastBlock (864B)!
    tlb_start, tlb_end = funcs["trimLastBlock"]
    tlb_va = pe.off_to_va(tlb_start)
    tlb_calls = find_calls_to(data, pe, (br_start, br_end), tlb_va)
    if len(tlb_calls) == 1:
        tlb_call_off = tlb_calls[0]
        tlb_orig = encode_call_rel32(pe.off_to_va(tlb_call_off), tlb_va)
    else:
        # Look for 5x NOP followed by `mov rcx, [rsp+stream_req_sp]; mov rbx, [rcx+0x58]`
        anchor = b"\x90" * 5 + b"\x48\x8b\x8c\x24" + struct.pack("<I", stream_req_sp)
        hits = find_all(data, anchor, (br_start, br_end))
        if len(hits) != 1:
            raise RuntimeError(f"keepAlives.beforeRequest: expected 1 trimLastBlock site, found calls={len(tlb_calls)} nops={len(hits)}")
        tlb_call_off = hits[0]
        tlb_orig = encode_call_rel32(pe.off_to_va(tlb_call_off), tlb_va)
    sites.append(
        PatchSite(
            "cache-keepalive",
            "modelapiccpa.(*keepAlives).beforeRequest -> skip trimLastBlock (preserve prompt prefix)",
            pe.off_to_va(tlb_call_off),
            tlb_call_off,
            tlb_orig,
            nops(5),
        )
    )

    # 4. Reserve 2 adjacent unused `halloween` `.noptrbss` uint64 globals (`g_hash`, `g_val`)
    hw_offs, g_hash_va, g_val_va = _locate_halloween_globals(data, pe, funcs["halloweenInit"])
    for idx, hw_off in enumerate(hw_offs):
        role = "session hash" if idx == 0 else "packed telemetry"
        hw_zero = bytes.fromhex("31c0909090")
        sites.append(
            PatchSite(
                "cache-keepalive",
                f"halloween.init -> reserve .noptrbss uint64 ({role})",
                pe.off_to_va(hw_off),
                hw_off,
                None if bytes(data[hw_off : hw_off + 5]) == hw_zero else bytes(data[hw_off : hw_off + 5]),
                hw_zero,
            )
        )

    # 5. Go reflection metadata for `*modelapiccpa.keepAlive` & `*types.StatusLineData`
    _, _, _, ka_fields = go_struct_type(data, pe, "*modelapiccpa.keepAlive")
    ka_map = {nm: boff for _, nm, _, _, boff in ka_fields}
    for req_nm in ("refreshedAt", "pingsSent", "pingsLeft", "stopTimer"):
        if req_nm not in ka_map:
            raise RuntimeError(f"*modelapiccpa.keepAlive missing {req_nm!r}")
    ref_off, sent_off, left_off, stop_timer_off = (
        ka_map["refreshedAt"],
        ka_map["pingsSent"],
        ka_map["pingsLeft"],
        ka_map["stopTimer"],
    )
    if not (0 <= stop_timer_off < 0x80):
        raise RuntimeError(f"*modelapiccpa.keepAlive.stopTimer offset {stop_timer_off:#x} exceeds disp8")
    sched_store = b"\x48\x89\x41" + bytes([stop_timer_off])
    sched_orig = sched_store + b"\xc9\xc3"

    _, sl_size, sl_ptrb, sl_fields = go_struct_type(data, pe, "*types.StatusLineData")
    sl_by_name = {nm: (slot_off, fn_va, ft_va, boff) for slot_off, nm, fn_va, ft_va, boff in sl_fields}
    if "SessionID" not in sl_by_name or "TerminalWidth" not in sl_by_name:
        raise RuntimeError("*types.StatusLineData missing SessionID or TerminalWidth")
    session_id_off = sl_by_name["SessionID"][3]
    int_type_va = sl_by_name["TerminalWidth"][2]
    last_slot_off, last_nm, _, _, keepalive_field_off = sl_fields[-1]
    if last_nm not in ("statusLineDataInternal", "CacheKeepalive") or keepalive_field_off < sl_ptrb or keepalive_field_off + 8 > sl_size:
        raise RuntimeError(f"*types.StatusLineData trailing slot unusable: {last_nm}")
    orig_internal_type_va = pe.off_to_va(go_type_descriptor(data, pe, "*types.statusLineDataInternal"))
    rdata_bounds = (pe.section(".rdata").raw_ptr, pe.section(".rdata").raw_ptr + pe.section(".rdata").raw_size)
    internal_nm = b"statusLineDataInternal"
    internal_recs = [
        pe.off_to_va(i - 2)
        for i in find_all(data, internal_nm, rdata_bounds)
        if i >= 2 and data[i - 1] == len(internal_nm) and data[i - 2] == 0x08
    ]
    if len(internal_recs) != 1:
        raise RuntimeError(f"Expected 1 abi.Name for statusLineDataInternal, found {len(internal_recs)}")
    orig_internal_name_va = internal_recs[0]

    # 6. Locate hook targets in ccpaGenerate, keepAlivePings, scheduleNextPingLocked, ping, stopLocked, BuildStatusLineData
    gen_start, gen_end = funcs["ccpaGenerate"]
    kp_start, kp_end = funcs["keepAlivePings"]
    kp_va = pe.off_to_va(kp_start)
    kp_calls = find_calls_to(data, pe, (gen_start, gen_end), kp_va)
    if len(kp_calls) != 1:
        raise RuntimeError(f"modelapiccpa.(*Client).Generate: expected 1 keepAlivePings call, found {len(kp_calls)}")
    kp_call_in_gen = kp_calls[0]
    kp_call_va = pe.off_to_va(kp_call_in_gen)
    # Find nil FeatureProvider check:
    # - <= v1.5.26: 6B `31 c0 31 c9 eb ??` (or patched `e9 <disp32> 90` after `75 06`)
    # - v1.5.28+:   9B `31 c0 31 c9 e9 <disp32>` (or patched `e9 <disp32> 90*4` after `75 09`)
    nil_fp_off = None
    nil_fp_span = 6
    for off in range(gen_start + 2, kp_call_in_gen - 6):
        if data[off : off + 5] == b"\x31\xc0\x31\xc9\xeb" or (
            data[off] == 0xE9 and data[off + 5] == 0x90 and data[off - 2 : off] == b"\x75\x06"
        ):
            nil_fp_off = off
            nil_fp_span = 6
            break
        if data[off : off + 5] == b"\x31\xc0\x31\xc9\xe9" or (
            data[off] == 0xE9 and data[off + 5 : off + 9] == nops(4) and data[off - 2 : off] == b"\x75\x09"
        ):
            nil_fp_off = off
            nil_fp_span = 9
            break
    if nil_fp_off is None:
        raise RuntimeError("modelapiccpa.(*Client).Generate: nil FeatureProvider skip block not found")
    # Locate `[rsp+flags_off]` byte stored right before loading `keepAlivePings` args (`88 44 24 ??`)
    flag_sp_off = None
    for off in range(kp_call_in_gen - 24, kp_call_in_gen):
        if data[off : off + 3] == b"\x88\x44\x24":
            flag_sp_off = data[off + 3]
            break
    if flag_sp_off is None:
        raise RuntimeError("modelapiccpa.(*Client).Generate: expected mov [rsp+off], al before keepAlivePings")

    # v1.5.28+: check whether `Generate` evaluates `fp.GetBool("split-claude-system-prompt")` after `keepAlivePings`.
    # When FeatureProvider is nil, we must zero its stack spill slots in `.ccpa_nil` and guard the itab deref via `.split_guard`.
    split_guard_spec: dict[str, int] | None = None
    split_flag_str = b"split-claude-system-prompt"
    split_leas = [
        off
        for off, rex, modrm, tva in find_rip_leas(data, pe, (kp_call_in_gen + 5, min(gen_end, kp_call_in_gen + 0x40)))
        if rex == 0x48
        and modrm == 0x1D
        and (toff := pe.try_va_to_off(tva)) is not None
        and bytes(data[toff : toff + len(split_flag_str)]) == split_flag_str
    ]
    if split_leas:
        split_lea_off = split_leas[0]
        # Decode fp_itab_sp (`mov rax, [rsp+disp]`) and fp_data_sp (`mov rbx, [rsp+disp]`) right before `call keepAlivePings`.
        if data[kp_call_in_gen - 5 : kp_call_in_gen - 1] == b"\x48\x8b\x5c\x24":
            fp_data_sp = data[kp_call_in_gen - 1]
            itab_end = kp_call_in_gen - 5
        elif data[kp_call_in_gen - 8 : kp_call_in_gen - 4] == b"\x48\x8b\x9c\x24":
            fp_data_sp = struct.unpack_from("<I", data, kp_call_in_gen - 4)[0]
            itab_end = kp_call_in_gen - 8
        else:
            raise RuntimeError("modelapiccpa.(*Client).Generate: expected mov rbx, [rsp+fp_data] before keepAlivePings")
        if data[itab_end - 5 : itab_end - 1] == b"\x48\x8b\x44\x24":
            fp_itab_sp = data[itab_end - 1]
        elif data[itab_end - 8 : itab_end - 4] == b"\x48\x8b\x84\x24":
            fp_itab_sp = struct.unpack_from("<I", data, itab_end - 4)[0]
        else:
            raise RuntimeError("modelapiccpa.(*Client).Generate: expected mov rax, [rsp+fp_itab] before keepAlivePings")

        # Immediately after `call keepAlivePings`: `mov [rsp+pings_sp], rax`
        post_kp = kp_call_in_gen + 5
        if data[post_kp : post_kp + 4] == b"\x48\x89\x44\x24":
            pings_sp = data[post_kp + 4]
            sg_off = post_kp + 5
        elif data[post_kp : post_kp + 4] == b"\x48\x89\x84\x24":
            pings_sp = struct.unpack_from("<I", data, post_kp + 4)[0]
            sg_off = post_kp + 8
        else:
            raise RuntimeError("modelapiccpa.(*Client).Generate: expected mov [rsp+pings_sp], rax after keepAlivePings")

        # `mov rax, [rsp+fp_data_sp]` sits immediately before `lea rbx, ["split-claude-system-prompt"]`.
        fp_data_load = (
            b"\x48\x8b\x44\x24" + bytes([fp_data_sp])
            if fp_data_sp < 0x80
            else b"\x48\x8b\x84\x24" + struct.pack("<I", fp_data_sp)
        )
        sg_resume_off = split_lea_off - len(fp_data_load)
        if bytes(data[sg_resume_off : split_lea_off]) != fp_data_load:
            raise RuntimeError("modelapiccpa.(*Client).Generate: unexpected instruction before split-claude string LEA")
        sg_span = sg_resume_off - sg_off
        if sg_span < 9:
            raise RuntimeError(f"modelapiccpa.(*Client).Generate: split-claude guard span too small ({sg_span}B)")

        # Extract GetBool vtable offset (`mov rcx, [rcx+disp8]`) from stock site or existing cave stub.
        if data[sg_off] == 0xE9:
            sg_tgt_va = decode_rel32(data, sg_off, pe.off_to_va(sg_off), 0xE9)
            sg_tgt_off = pe.va_to_off(sg_tgt_va)
            gb_idx = data.find(b"\x48\x8b\x49", sg_tgt_off, min(tlb_end, sg_tgt_off + 32))
            if gb_idx < 0:
                raise RuntimeError("modelapiccpa.(*Client).Generate: could not recover GetBool offset from .split_guard")
            getbool_off = data[gb_idx + 3]
        else:
            if data[sg_resume_off - 4 : sg_resume_off - 1] != b"\x48\x8b\x49":
                raise RuntimeError("modelapiccpa.(*Client).Generate: expected `mov rcx, [rcx+disp8]` before split-claude load")
            getbool_off = data[sg_resume_off - 1]

        # Locate `split_done_off`: `movzx eax, byte ptr [rsp+flag_sp_off]` + `mov rcx, [rsp+pings_sp]` after `call rdx`.
        done_pat = (
            b"\x0f\xb6\x44\x24"
            + bytes([flag_sp_off])
            + (
                b"\x48\x8b\x4c\x24" + bytes([pings_sp])
                if pings_sp < 0x80
                else b"\x48\x8b\x8c\x24" + struct.pack("<I", pings_sp)
            )
        )
        done_hits = find_all(data, done_pat, (split_lea_off, min(gen_end, split_lea_off + 0x40)))
        if len(done_hits) != 1:
            raise RuntimeError(f"modelapiccpa.(*Client).Generate: expected 1 post-split-claude merge, found {len(done_hits)}")
        split_guard_spec = {
            "guard_off": sg_off,
            "guard_span": sg_span,
            "resume_off": sg_resume_off,
            "done_off": done_hits[0],
            "fp_itab_sp": fp_itab_sp,
            "fp_data_sp": fp_data_sp,
            "getbool_off": getbool_off,
        }

    # keepAlivePings stock layout: locate `ret` (`c9 c3`) after 2nd flag call (`ff d2`) so call os.Getenv lands at a valid PC!
    # We replace keepAlivePings body cleanly while calling `os.Getenv` at its exact stock return PC or right before `leave; ret`?
    # Wait: in Go x64 pclntab, every `call` MUST be at a pc-offset present in stock pcdata, OR call os.Getenv directly at the stock `ff d2` (+2 -> NOPs / call)!
    # Even better: keepAlivePings has `ff d2` (`call rdx`, 2B) at off1 and `ff d2` at off2 (`kp_start + 0x3a` and `kp_start + 0x62` in v1.5.21)!
    # Wait: `e8 <rel32>` is 5 bytes! Look at keepAlivePings disassembly:
    #   kp+0x38: `nop; call rdx` or `mov ecx, 0x1e (5B) + call rdx (2B)` = 7 bytes ending at the EXACT return PC `kp_start + 0x3c`!!
    # Check ALL `ff d2` (`call rdx`) in keepAlivePings: find the first one that has at least 5 bytes available ending at `ff d2 + 2`!
    kp_ffd2 = [
        o for o in range(kp_start, kp_end - 2) if data[o : o + 2] == b"\xff\xd2"
    ]
    if len(kp_ffd2) < 1:
        # Check if already patched: find `e8 <rel32>` calling `os.Getenv` inside keepAlivePings!
        getenv_calls_in_kp = find_calls_to(data, pe, (kp_start, kp_end), pe.off_to_va(funcs["osGetenv"][0]))
        if len(getenv_calls_in_kp) != 1:
            raise RuntimeError("keepAlivePings: neither stock `call rdx` nor patched `call os.Getenv` found")
        kp_env_call_off = getenv_calls_in_kp[0]
    else:
        # Place `call os.Getenv` so `(kp_env_call_off + 5) == (kp_ffd2[0] + 2)`! Exact stock return PC!
        kp_env_call_off = kp_ffd2[0] + 2 - 5
    # Verify there is enough room before `kp_env_call_off` after prologue (`sub rsp, imm8` at ~`+0x0a..+0x0e`)
    sub_rsp_idx = data.find(b"\x48\x83\xec", kp_start, kp_start + 0x20)
    if sub_rsp_idx < 0:
        raise RuntimeError("keepAlivePings: sub rsp, imm8 prologue not found")
    kp_body_start = sub_rsp_idx + 4
    if kp_env_call_off - kp_body_start < 16:
        raise RuntimeError("keepAlivePings: insufficient room before stock call PC for os.Getenv setup")
    # Check epilogue `c9 c3` near end of keepAlivePings (last `c9 c3` before morestack)
    kp_rets = [o for o in range(kp_env_call_off + 5, kp_end - 2) if data[o : o + 2] == b"\xc9\xc3"]
    if not kp_rets:
        raise RuntimeError("keepAlivePings: no epilogue leave;ret found after call")
    kp_epi_off = kp_rets[-1]

    # scheduleNextPingLocked tail: `mov [rcx+stopTimer], rax; leave; ret` (`48 89 41 <off> c9 c3`) or already-patched `e9 <disp32> 90`
    sched_start, sched_end = funcs["scheduleNextPingLocked"]
    sched_epi = [
        o for o in range(sched_start, sched_end - 6)
        if data[o : o + 6] == sched_orig or (data[o] == 0xE9 and data[o + 5] == 0x90)
    ]
    if len(sched_epi) != 1:
        raise RuntimeError(f"scheduleNextPingLocked: expected 1 epilogue hook site, found {len(sched_epi)}")
    sched_hook_off = sched_epi[0]
    # Prologue spill slots in scheduleNextPingLocked: `mov [rsp+0x68], rbx; mov [rsp+0x70], rcx; mov [rsp+0x78], rdi` (scan bytes `48 89 5c 24 ??`, `48 89 4c 24 ??`, `48 89 7c 24 ??`)
    sched_rbx = find_all(data, b"\x48\x89\x5c\x24", (sched_start, sched_start + 0x40))
    sched_rcx = find_all(data, b"\x48\x89\x4c\x24", (sched_start, sched_start + 0x40))
    sched_rdi = find_all(data, b"\x48\x89\x7c\x24", (sched_start, sched_start + 0x40))
    if not sched_rbx or not sched_rcx or not sched_rdi:
        raise RuntimeError("scheduleNextPingLocked: missing prologue spill slots")
    sched_frame = data[sub + 3] if (sub := data.find(b"\x48\x83\xec", sched_start, sched_start + 0x30)) >= 0 else None
    if sched_frame is None:
        raise RuntimeError("scheduleNextPingLocked: missing sub rsp, imm8")
    # Inside `[rbp+X]`, `[rsp+slot] == [rbp + slot - (sched_frame + 8)]`? Wait: push rbp; mov rbp, rsp; sub rsp, frame -> rbp = rsp + frame -> [rsp+slot] == [rbp + slot - frame]!
    s_ptr_rbp = data[sched_rbx[0] + 4] - sched_frame
    s_len_rbp = data[sched_rcx[0] + 4] - sched_frame
    s_ka_rbp = data[sched_rdi[0] + 4] - sched_frame

    # keepAlives.ping prologue spill slots & 4 mapdelete_faststr exit hooks
    ping_start, ping_end = funcs["keepAlivesPing"]
    sub_ping = data.find(b"\x48\x81\xec", ping_start, ping_start + 0x30)
    if sub_ping < 0:
        raise RuntimeError("keepAlives.ping: missing sub rsp, imm32")
    ping_frame = struct.unpack_from("<I", data, sub_ping + 3)[0]
    p_rbx = find_all(data, b"\x48\x89\x9c\x24", (ping_start, ping_start + 0x50))
    p_rcx = find_all(data, b"\x48\x89\x8c\x24", (ping_start, ping_start + 0x50))
    p_rdi = find_all(data, b"\x48\x89\xbc\x24", (ping_start, ping_start + 0x50))
    if not p_rbx or not p_rcx or not p_rdi:
        raise RuntimeError("keepAlives.ping: missing prologue spill slots")
    p_ptr_rbp = struct.unpack_from("<I", data, p_rbx[0] + 4)[0] - ping_frame
    p_len_rbp = struct.unpack_from("<I", data, p_rcx[0] + 4)[0] - ping_frame
    p_ka_rbp = struct.unpack_from("<I", data, p_rdi[0] + 4)[0] - ping_frame

    mapdel_va = pe.off_to_va(funcs["mapdeleteFaststr"][0])
    ping_dels = find_calls_to(data, pe, (ping_start, ping_end), mapdel_va)
    if len(ping_dels) != 4:
        raise RuntimeError(f"keepAlives.ping: expected 4 mapdelete_faststr calls, found {len(ping_dels)}")
    # Note: one of the 4 exits has `dec qword ptr [rdi+left_off]` within 0x50B before `call mapdelete` (exhausted = 2, others failed = 3).
    left_write_needle = b"\x48\x89\x57" + bytes([left_off])
    ping_hooks: list[tuple[int, bytes, int]] = []  # (hook_off, orig_5B, state)
    cave_va = pe.off_to_va(tlb_start)
    cave_end_va = pe.off_to_va(tlb_end)
    for del_off in ping_dels:
        # If site is `90 90 bb ff ff ff ff` (line 105), skip the 2 NOPs to hook 5B `bb ff ff ff ff`!
        cand_off = del_off + 5
        if data[cand_off : cand_off + 2] == b"\x90\x90":
            cand_off += 2
        if data[cand_off] == 0xE9:
            # Already patched: recover orig 5B from end of its trampoline? Use structural replay lookup below
            # Store marker in cave or extract from cave target!
            tgt_va = decode_rel32(data, cand_off, pe.off_to_va(cand_off), 0xE9)
            if tgt_va is None or not (cave_va <= tgt_va < cave_end_va):
                raise RuntimeError("keepAlives.ping: unexpected jmp at exit hook")
            # We'll locate orig_5B by checking known patterns (either `bb ff ff ff ff` or `c6 44 24 .. 00`)
            # Or read the 5B right before the final `jmp back` at the tail of the stub!
            # We'll decode orig_5B reliably once cave layout is deterministic, or scan backward in stub:
            tgt_off = pe.va_to_off(tgt_va)
            jback = data.find(b"\xe9", tgt_off, min(tlb_end, tgt_off + 64))
            # Check valid tail right before jmp rel32 to `cand_off + 5`:
            resume_target = pe.off_to_va(cand_off + 5)
            orig_5 = None
            for k in range(tgt_off + 10, min(tlb_end - 5, tgt_off + 80)):
                if data[k] == 0xE9 and decode_rel32(data, k, pe.off_to_va(k), 0xE9) == resume_target:
                    orig_5 = bytes(data[k - 5 : k])
                    break
            if orig_5 is None:
                raise RuntimeError("keepAlives.ping: failed to recover original 5B from existing stub")
        else:
            orig_5 = bytes(data[cand_off : cand_off + 5])
            if orig_5[0] not in (0xBB, 0xC6):
                raise RuntimeError(f"keepAlives.ping: unexpected 5B instruction at exit hook: {orig_5.hex()}")
        is_exhausted = data.find(left_write_needle, max(ping_start, del_off - 0x60), del_off) != -1
        ping_hooks.append((cand_off, orig_5, 2 if is_exhausted else 3))

    # keepAlives.stopLocked entry hook (`mov [rsp+0x38], rax`, 5B `48 89 44 24 ??`)
    stop_start, stop_end = funcs["keepAlivesStopLocked"]
    stop_mov_hits = find_all(data, b"\x48\x89\x44\x24", (stop_start + 8, min(stop_end, stop_start + 0x30)))
    stop_hook_off = None
    for cand in stop_mov_hits:
        if cand + 5 <= stop_end and data[cand + 5 : cand + 9] == b"\x48\x89\x5c\x24":
            stop_hook_off = cand
            stop_orig_5 = bytes(data[cand : cand + 5])
            break
    if stop_hook_off is None:
        # Already patched: find `jmp <cave>` right before `mov [rsp+...], rbx` (`48 89 5c 24`)
        rbx_hits = find_all(data, b"\x48\x89\x5c\x24", (stop_start + 8, min(stop_end, stop_start + 0x30)))
        if not rbx_hits or data[rbx_hits[0] - 5] != 0xE9:
            raise RuntimeError("keepAlives.stopLocked: could not find entry hook site")
        stop_hook_off = rbx_hits[0] - 5
        tgt_off = pe.va_to_off(decode_rel32(data, stop_hook_off, pe.off_to_va(stop_hook_off), 0xE9))
        resume_target = pe.off_to_va(stop_hook_off + 5)
        stop_orig_5 = None
        for k in range(tgt_off + 10, min(tlb_end - 5, tgt_off + 80)):
            if data[k] == 0xE9 and decode_rel32(data, k, pe.off_to_va(k), 0xE9) == resume_target:
                stop_orig_5 = bytes(data[k - 5 : k])
                break
        if stop_orig_5 is None:
            raise RuntimeError("keepAlives.stopLocked: could not recover original 5B from stub")

    # BuildStatusLineData single exit: `48 89 c8 c9 c3` (`mov rax, rcx; leave; ret`) or already-patched `e9 <disp32>`
    bsl_start, bsl_end = funcs["BuildStatusLineData"]
    bsl_hits = find_all(data, bytes.fromhex("4889c8c9c3"), (bsl_start, bsl_end))
    if len(bsl_hits) == 1:
        bsl_hook_off = bsl_hits[0]
        bsl_orig_5 = bytes.fromhex("4889c8c9c3")
    else:
        # Check for single `e9` pointing into trimLastBlock cave
        bsl_jmp_hits = [
            o for o in range(bsl_start, bsl_end - 5)
            if data[o] == 0xE9 and (t := decode_rel32(data, o, pe.off_to_va(o), 0xE9)) is not None and cave_va <= t < cave_end_va
        ]
        if len(bsl_jmp_hits) != 1:
            raise RuntimeError(f"BuildStatusLineData: expected 1 epilogue hook site, found stock={len(bsl_hits)} patched={len(bsl_jmp_hits)}")
        bsl_hook_off = bsl_jmp_hits[0]
        bsl_orig_5 = bytes.fromhex("4889c8c9c3")

    # 7. Assemble everything inside `trimLastBlock` cave (zero `call` instructions -> zero unmapped PCs!)
    # Helper register convention for `writer_common`:
    #   Inputs: rsi = trajID.ptr, rdi = trajID.len, r11 = ka (*keepAlive, unused if r10d==0), r10d = state (0..3), r9 = return VA
    #   Clobbers: rax, rbx, rcx, rdx, rsi, rdi, r8, r10, r11 (NEVER touches r9, rbp, rsp, r12..r15!)
    #   Wait: `ccpa_nil_stub`, `sched_hook`, `ping_hooks[0..3]`, `stop_hook`, `bsl_hook`, `writer_common`, strings/abi.Name.
    wall_to_int = 0xDD7B17F80
    unix_to_int = 0xE7791F700
    env_bytes = b"AGY_CACHE_MAX_TOUCHES\x00"
    field_name = b"CacheKeepalive"
    field_tag = b'json:"cache_keepalive,omitempty"'
    abi_name_bytes = bytes([0x03, len(field_name)]) + field_name + bytes([len(field_tag)]) + field_tag

    # First place static data (env_bytes + abi_name_bytes) right at start OR end?
    # Putting data at start of cave makes their VAs fixed constants before assembling code!
    env_off = tlb_start
    env_va = pe.off_to_va(env_off)
    env_padded = env_bytes + b"\x00" * ((4 - len(env_bytes) % 4) % 4)
    abi_off = env_off + len(env_padded)
    abi_name_va = pe.off_to_va(abi_off)
    abi_padded = abi_name_bytes + b"\x00" * ((4 - len(abi_name_bytes) % 4) % 4)
    code_va = abi_name_va + len(abi_padded)

    def push_volatile() -> bytes:
        # Push 9 volatile registers (rax,rbx,rcx,rdx,rsi,rdi,r8,r10,r11) + r9 (10 regs = 80B)
        return bytes.fromhex("5053515256574150415141524153")

    def pop_volatile() -> bytes:
        return bytes.fromhex("415b415a415941585f5e5a595b58")

    # Assemble all stubs + writer_common together in one relocatable block!
    ops: list = []

    # --- Entry 0: ccpaGenerate nil FeatureProvider trampoline ---
    def _enc_store_rax_rsp(sp: int) -> bytes:
        return b"\x48\x89\x44\x24" + bytes([sp]) if sp < 0x80 else b"\x48\x89\x84\x24" + struct.pack("<I", sp)

    def _enc_load_rcx_rsp(sp: int) -> bytes:
        return b"\x48\x8b\x4c\x24" + bytes([sp]) if sp < 0x80 else b"\x48\x8b\x8c\x24" + struct.pack("<I", sp)

    ops += [
        ".ccpa_nil",
        bytes.fromhex("c64424") + bytes([flag_sp_off, 0]),  # mov byte ptr [rsp+flag_sp], 0
        bytes.fromhex("31c031db"),                          # xor eax, eax; xor ebx, ebx
    ]
    if split_guard_spec is not None:
        ops += [
            _enc_store_rax_rsp(split_guard_spec["fp_itab_sp"]),
            _enc_store_rax_rsp(split_guard_spec["fp_data_sp"]),
        ]
    ops += [
        ("jmp32", kp_call_va),                              # jmp call keepAlivePings
    ]
    if split_guard_spec is not None:
        ops += [
            ".split_guard",
            _enc_load_rcx_rsp(split_guard_spec["fp_itab_sp"]),              # mov rcx, [rsp+fp_itab_sp]
            bytes.fromhex("4885c9"),                                        # test rcx, rcx
            ("jcc32", 0x4, pe.off_to_va(split_guard_spec["done_off"])),     # je split_done_va
            bytes.fromhex("488b49") + bytes([split_guard_spec["getbool_off"]]),  # mov rcx, [rcx+getbool_off]
            ("jmp32", pe.off_to_va(split_guard_spec["resume_off"])),        # jmp split_resume_va
        ]

    # --- Entry 1: scheduleNextPingLocked tail hook (`mov [rcx+stopTimer], rax; leave; ret`) ---
    # Note: reads spill slots relative to RBP BEFORE `leave`! `[rbp + disp8]`
    ops += [
        ".sched_hook",
        sched_store,                                        # mov [rcx+stopTimer], rax
        bytes.fromhex("488b75") + struct.pack("<b", s_ptr_rbp),  # mov rsi, [rbp+s_ptr]
        bytes.fromhex("488b7d") + struct.pack("<b", s_len_rbp),  # mov rdi, [rbp+s_len]
        bytes.fromhex("4c8b5d") + struct.pack("<b", s_ka_rbp),   # mov r11, [rbp+s_ka]
        bytes.fromhex("41ba") + struct.pack("<I", 1),       # mov r10d, 1
        ("lea64", (0x4C, 0x0D), ".plain_ret"),              # lea r9, [rip -> .plain_ret]
        ("jmp32", ".writer_common"),
        ".plain_ret",
        bytes.fromhex("c9c3"),                              # leave; ret
    ]

    # --- Entry 2..5: keepAlives.ping 4 exit hooks ---
    for idx, (h_off, orig_5, state) in enumerate(ping_hooks):
        resume_va = pe.off_to_va(h_off + 5)
        ops += [
            f".ping_{idx}",
            push_volatile(),
            bytes.fromhex("41ba") + struct.pack("<I", state),        # mov r10d, state (2 or 3)
            ("lea64", (0x4C, 0x0D), f".ping_res_{idx}"),
            ("jmp32", ".ping_common"),
            f".ping_res_{idx}",
            pop_volatile(),
            orig_5,
            ("jmp32", resume_va),
        ]

    ops += [
        ".ping_common",
        bytes.fromhex("488b75") + struct.pack("<b", p_ptr_rbp),      # mov rsi, [rbp+p_ptr]
        bytes.fromhex("488b7d") + struct.pack("<b", p_len_rbp),      # mov rdi, [rbp+p_len]
        bytes.fromhex("4c8b5d") + struct.pack("<b", p_ka_rbp),       # mov r11, [rbp+p_ka]
        ("jmp8", ".writer_common"),
    ]

    # --- Entry 6: keepAlives.stopLocked entry hook (`rbx = trajID.ptr, rcx = trajID.len`) ---
    stop_resume_va = pe.off_to_va(stop_hook_off + 5)
    ops += [
        ".stop_hook",
        push_volatile(),
        bytes.fromhex("4889de4889cf"),                      # mov rsi, rbx; mov rdi, rcx
        bytes.fromhex("4531d2"),                            # xor r10d, r10d (state = 0)
        ("lea64", (0x4C, 0x0D), ".stop_res"),
        ("jmp32", ".writer_common"),
        ".stop_res",
        pop_volatile(),
        stop_orig_5,
        ("jmp32", stop_resume_va),
    ]

    # --- Common telemetry writer (`rsi=ptr, rdi=len, r11=ka, r10d=state, r9=return VA`) ---
    # FNV-1a 32-bit hash -> `eax` (non-zero: if 0 -> inc eax).
    # Clobbers `eax, ebx, rcx, rdx, rsi, rdi, r8`. Keeps `r9, r10, r11`.
    ops += [
        ".writer_common",
        bytes.fromhex("4885ff"),                            # test rdi, rdi
        ("jcc8", 0x4, ".w_ret"),                            # je .w_ret
        bytes.fromhex("b8c59d1c81"),                        # mov eax, 0x811c9dc5
        ".w_hash",
        bytes.fromhex("0fb60e48ffc6"),                      # movzx ecx, byte ptr [rsi]; inc rsi
        bytes.fromhex("31c8"),                              # xor eax, ecx
        bytes.fromhex("69c093010001"),                      # imul eax, eax, 0x01000193
        bytes.fromhex("48ffcf"),                            # dec rdi
        ("jcc8", 0x5, ".w_hash"),                           # jne .w_hash
        bytes.fromhex("85c07502ffc0"),                      # test eax, eax; jne +2; inc eax
        bytes.fromhex("4585d2"),                            # test r10d, r10d
        ("jcc8", 0x5, ".w_nonclear"),                       # jne .w_nonclear
        # state == 0: if dword ptr [g_hash_va] == eax -> store 0 to [g_val_va]
        ("rip_mem", b"\x39\x05", g_hash_va),                # cmp dword ptr [rip -> g_hash], eax
        ("jcc8", 0x5, ".w_ret"),                            # jne .w_ret
        bytes.fromhex("31c0"),                              # xor eax, eax
        ("rip_mem", b"\x48\x89\x05", g_val_va),             # mov qword ptr [rip -> g_val], rax
        ".w_ret",
        bytes.fromhex("41ffe1"),                            # jmp r9
        ".w_nonclear",
        bytes.fromhex("4d85db"),                            # test r11, r11
        ("jcc8", 0x4, ".w_ret"),                            # je .w_ret
        bytes.fromhex("498b4b") + bytes([sent_off]),        # mov rcx, [r11 + sent_off]
        bytes.fromhex("4885c9"),                            # test rcx, rcx
        ("jcc8", 0x5, ".w_verify"),                         # jne .w_verify
        ("rip_mem", b"\x89\x05", g_hash_va),                # mov dword ptr [rip -> g_hash], eax
        ("jmp8", ".w_pack"),
        ".w_verify",
        ("rip_mem", b"\x39\x05", g_hash_va),                # cmp dword ptr [rip -> g_hash], eax
        ("jcc8", 0x5, ".w_ret"),                            # jne .w_ret
        ".w_pack",
        # Load `time.Time` (`wall` = [r11 + ref_off], `ext` = [r11 + ref_off + 8]) -> unix seconds in rdx
        bytes.fromhex("498b43") + bytes([ref_off]),         # mov rax, [r11 + ref_off]  (wall)
        bytes.fromhex("498b53") + bytes([ref_off + 8]),     # mov rdx, [r11 + ref_off + 8] (ext)
        bytes.fromhex("4885c0"),                            # test rax, rax
        ("jcc8", 0x9, ".w_nomono"),                         # jns .w_nomono (bit 63 clear)
        bytes.fromhex("48d1e048c1e81f"),                    # wall seconds = (wall << 1) >> 31
        bytes.fromhex("48ba") + struct.pack("<Q", wall_to_int),
        bytes.fromhex("4801c2"),                            # add rdx, rax
        ".w_nomono",
        bytes.fromhex("48b8") + struct.pack("<Q", unix_to_int),
        bytes.fromhex("4829c2"),                            # sub rdx, unix_to_int -> unix seconds
        bytes.fromhex("4885d2"),                            # test rdx, rdx
        ("jcc8", 0x9, ".w_ts_nonneg"),                      # jns
        bytes.fromhex("31d2"),                              # xor edx, edx
        ".w_ts_nonneg",
        bytes.fromhex("48b8") + struct.pack("<Q", 0x3FFFFFFFF),
        bytes.fromhex("4821c2"),                            # and rdx, 0x3ffffffff (bits 0..33)
        # clamp sent (rcx) and left (r8) to 0..255
        bytes.fromhex("498b4b") + bytes([sent_off]),        # mov rcx, [r11 + sent_off]
        bytes.fromhex("4885c9"),                            # test rcx, rcx
        ("jcc8", 0xD, ".w_s_pos"),                          # jge
        bytes.fromhex("31c9"),
        ".w_s_pos",
        bytes.fromhex("4881f9ff000000"),                    # cmp rcx, 255
        ("jcc8", 0xE, ".w_s_ok"),                           # jle
        bytes.fromhex("b9ff000000"),                        # mov ecx, 255
        ".w_s_ok",
        bytes.fromhex("4d8b43") + bytes([left_off]),        # mov r8, [r11 + left_off]
        bytes.fromhex("4d85c0"),                            # test r8, r8
        ("jcc8", 0xD, ".w_l_pos"),                          # jge
        bytes.fromhex("4531c0"),                            # xor r8d, r8d
        ".w_l_pos",
        bytes.fromhex("4981f8ff000000"),                    # cmp r8, 255
        ("jcc8", 0xE, ".w_l_ok"),                           # jle
        bytes.fromhex("41b8ff000000"),                      # mov r8d, 255
        ".w_l_ok",
        bytes.fromhex("48c1e122"),                          # shl rcx, 34
        bytes.fromhex("4809ca"),                            # or rdx, rcx
        bytes.fromhex("49c1e02a"),                          # shl r8, 42
        bytes.fromhex("4c09c2"),                            # or rdx, r8
        bytes.fromhex("4d63d2"),                            # movsxd r10, r10d
        bytes.fromhex("49c1e232"),                          # shl r10, 50
        bytes.fromhex("4c09d2"),                            # or rdx, r10
        ("rip_mem", b"\x48\x89\x15", g_val_va),             # mov qword ptr [rip -> g_val], rdx
        bytes.fromhex("41ffe1"),                            # jmp r9
    ]

    # --- Entry 7: BuildStatusLineData tail hook (`mov rax, rcx; leave; ret`) ---
    ops += [
        ".bsl_hook",
        bytes.fromhex("4889c8"),                            # mov rax, rcx (*StatusLineData)
        bytes.fromhex("4885c0"),                            # test rax, rax
        ("jcc8", 0x4, ".bsl_ret"),                          # je .bsl_ret
        bytes.fromhex("488b70") + bytes([session_id_off]),  # mov rsi, [rax + sid_off]
        bytes.fromhex("488b78") + bytes([session_id_off + 8]),  # mov rdi, [rax + sid_off + 8]
        bytes.fromhex("4885ff"),                            # test rdi, rdi
        ("jcc8", 0x4, ".bsl_ret"),                          # je .bsl_ret
        bytes.fromhex("b9c59d1c81"),                        # mov ecx, 0x811c9dc5
        ".bsl_hash",
        bytes.fromhex("0fb61648ffc6"),                      # movzx edx, byte ptr [rsi]; inc rsi
        bytes.fromhex("31d1"),                              # xor ecx, edx
        bytes.fromhex("69c993010001"),                      # imul ecx, ecx, 0x01000193
        bytes.fromhex("48ffcf"),                            # dec rdi
        ("jcc8", 0x5, ".bsl_hash"),                         # jne .bsl_hash
        bytes.fromhex("85c97502ffc1"),                      # test ecx, ecx; jne +2; inc ecx
        ("rip_mem", b"\x8b\x15", g_hash_va + 4),            # mov edx, dword ptr [rip -> g_hash + 4]
        bytes.fromhex("85d2"),                              # test edx, edx
        ("jcc8", 0x5, ".bsl_check_sid"),                    # jne .bsl_check_sid
        ("rip_mem", b"\x89\x0d", g_hash_va + 4),            # mov dword ptr [rip -> g_hash + 4], ecx
        ("jmp8", ".bsl_matched"),
        ".bsl_check_sid",
        bytes.fromhex("39ca"),                              # cmp edx, ecx
        ("jcc8", 0x4, ".bsl_matched"),                      # je .bsl_matched
        ("rip_mem", b"\x89\x0d", g_hash_va + 4),            # mov dword ptr [rip -> g_hash + 4], ecx
        bytes.fromhex("31d2"),                              # xor edx, edx
        ("rip_mem", b"\x89\x15", g_hash_va),                # mov dword ptr [rip -> g_hash], edx
        ("rip_mem", b"\x48\x89\x15", g_val_va),             # mov qword ptr [rip -> g_val], rdx
        ".bsl_ret",
        bytes.fromhex("c9c3"),                              # leave; ret
        ".bsl_matched",
        ("rip_mem", b"\x48\x8b\x15", g_val_va),             # mov rdx, qword ptr [rip -> g_val]
        bytes.fromhex("488990") + struct.pack("<I", keepalive_field_off),  # mov [rax + keepalive_field_off], rdx
        bytes.fromhex("c9c3"),                              # leave; ret
        ".kp_parse",
        bytes.fromhex("4885db"),                            # test rbx, rbx
        ("jcc8", 0x4, ".kp_def"),                           # je .kp_def
        bytes.fromhex("31c931d2"),                          # xor ecx, ecx; xor edx, edx
        ".kp_loop",
        bytes.fromhex("0fb63410"),                          # movzx esi, byte ptr [rax+rdx]
        bytes.fromhex("83ee30"),                            # sub esi, '0'
        bytes.fromhex("83fe0a"),                            # cmp esi, 10
        ("jcc8", 0x3, ".kp_def"),                           # jae .kp_def
        bytes.fromhex("486bc90a"),                          # imul rcx, rcx, 10
        bytes.fromhex("4801f1"),                            # add rcx, rsi
        bytes.fromhex("48ffc2"),                            # inc rdx
        bytes.fromhex("4839da"),                            # cmp rdx, rbx
        ("jcc8", 0x2, ".kp_loop"),                          # jb .kp_loop
        bytes.fromhex("4889c8"),                            # mov rax, rcx
        bytes.fromhex("c9c3"),                              # leave; ret
        ".kp_def",
        bytes.fromhex("b804000000"),                        # mov eax, 4
        bytes.fromhex("c9c3"),                              # leave; ret
    ]

    # Resolve label VAs from code_va by running a dry pass on `_assemble_x64`? Wait: `_assemble_x64` resolves internal labels itself!
    # We also want external hook target VAs (`ccpa_nil`, `sched_hook`, `ping_0..3`, `stop_hook`, `bsl_hook`)!
    # Quick helper: compute label byte offsets from `ops`:
    lbl_offs: dict[str, int] = {}
    pos = 0
    for item in ops:
        if isinstance(item, str):
            lbl_offs[item] = pos
        elif isinstance(item, (bytes, bytearray)):
            pos += len(item)
        elif item[0] in ("jmp8", "jcc8"):
            pos += 2
        elif item[0] in ("jmp32",):
            pos += 5
        elif item[0] == "jcc32":
            pos += 6
        elif item[0] == "lea64":
            pos += 7
        elif item[0] == "rip_mem":
            pos += len(item[1]) + 4
    code_bytes = _assemble_x64(code_va, ops)
    cave_payload = env_padded + abi_padded + code_bytes
    if len(cave_payload) > tlb_end - tlb_start:
        raise RuntimeError(f"keepalive cave needs {len(cave_payload)}B, trimLastBlock has {tlb_end - tlb_start}B")

    sites.append(
        PatchSite(
            "cache-keepalive",
            "modelapiccpa.trimLastBlock -> keepalive telemetry cave & CacheKeepalive abi.Name",
            pe.off_to_va(tlb_start),
            tlb_start,
            None if bytes(data[tlb_start : tlb_start + len(cave_payload)]) == cave_payload else bytes(data[tlb_start : tlb_start + len(cave_payload)]),
            cave_payload,
        )
    )

    # Hook ccpaGenerate nil FeatureProvider -> `.ccpa_nil`
    ccpa_nil_va = code_va + lbl_offs[".ccpa_nil"]
    nil_patched = encode_jmp_rel32(pe.off_to_va(nil_fp_off), ccpa_nil_va) + nops(nil_fp_span - 5)
    sites.append(
        PatchSite(
            "cache-keepalive",
            "modelapiccpa.(*Client).Generate -> route nil FeatureProvider through keepAlivePings",
            pe.off_to_va(nil_fp_off),
            nil_fp_off,
            None if bytes(data[nil_fp_off : nil_fp_off + nil_fp_span]) == nil_patched else bytes(data[nil_fp_off : nil_fp_off + nil_fp_span]),
            nil_patched,
        )
    )
    if split_guard_spec is not None:
        sg_off = split_guard_spec["guard_off"]
        sg_span = split_guard_spec["guard_span"]
        sg_va = code_va + lbl_offs[".split_guard"]
        sg_patched = encode_jmp_rel32(pe.off_to_va(sg_off), sg_va) + nops(sg_span - 5)
        sites.append(
            PatchSite(
                "cache-keepalive",
                "modelapiccpa.(*Client).Generate -> skip split-claude-system-prompt when FeatureProvider is nil",
                pe.off_to_va(sg_off),
                sg_off,
                None if bytes(data[sg_off : sg_off + sg_span]) == sg_patched else bytes(data[sg_off : sg_off + sg_span]),
                sg_patched,
            )
        )

    # 7. Rebuild keepAlivePings body: zero spill slots, call os.Getenv("AGY_CACHE_MAX_TOUCHES") at exact stock PC, parse integer (default 4)
    getenv_va = pe.off_to_va(funcs["osGetenv"][0])
    pre_call_va = pe.off_to_va(kp_body_start)
    pre_call_room = kp_env_call_off - kp_body_start
    # Pre-call (<= 24B):
    #   lea rax, [rip -> env_va]          (7B)
    #   mov ebx, 21                       (5B: bb 15 00 00 00)
    #   (pad NOPs to kp_env_call_off)
    # Wait: zero pointer spill slots [rsp+0x28]/[rsp+0x30] just in case! `xor ecx, ecx; mov [rsp+0x28], rcx; mov [rsp+0x30], rcx` = 12B, total 24B!
    setup_core = _assemble_x64(
        pre_call_va,
        [
            ("lea64", (0x48, 0x05), env_va),
            b"\xbb" + struct.pack("<I", len(b"AGY_CACHE_MAX_TOUCHES")),
            bytes.fromhex("31c948894c242848894c2430"),
        ],
    )
    if len(setup_core) > pre_call_room:
        # Omit redundant xor/zeroing if room < 24B (prologue didn't touch rsp+0x28 before os.Getenv anyway, only keep if fits!)
        setup_core = _assemble_x64(
            pre_call_va,
            [
                ("lea64", (0x48, 0x05), env_va),
                b"\xbb" + struct.pack("<I", len(b"AGY_CACHE_MAX_TOUCHES")),
            ],
        )
        if len(setup_core) > pre_call_room:
            raise RuntimeError("keepAlivePings: pre-call area too small for os.Getenv setup")
    setup_bytes = setup_core + nops(pre_call_room - len(setup_core)) + encode_call_rel32(pe.off_to_va(kp_env_call_off), getenv_va)

    post_call_off = kp_env_call_off + 5
    post_call_va = pe.off_to_va(post_call_off)
    post_room = kp_epi_off - post_call_off
    kp_parse_va = code_va + lbl_offs[".kp_parse"]
    post_code = encode_jmp_rel32(post_call_va, kp_parse_va)
    if post_room < len(post_code):
        raise RuntimeError(f"keepAlivePings: post-call room ({post_room}B) too small")
    kp_full_patch = setup_bytes + post_code + nops(post_room - len(post_code))
    sites.append(
        PatchSite(
            "cache-keepalive",
            "modelapiccpa.keepAlivePings -> read AGY_CACHE_MAX_TOUCHES (default 4, 0 disables)",
            pre_call_va,
            kp_body_start,
            None if bytes(data[kp_body_start : kp_body_start + len(kp_full_patch)]) == kp_full_patch else bytes(data[kp_body_start : kp_body_start + len(kp_full_patch)]),
            kp_full_patch,
        )
    )

    # 8. Hook scheduleNextPingLocked, ping's 4 exits, stopLocked, StatusLineData StructField, and BuildStatusLineData
    sched_patched = encode_jmp_rel32(pe.off_to_va(sched_hook_off), code_va + lbl_offs[".sched_hook"]) + NOP
    sites.append(
        PatchSite(
            "cache-keepalive",
            "modelapiccpa.(*keepAlives).scheduleNextPingLocked -> publish live telemetry",
            pe.off_to_va(sched_hook_off),
            sched_hook_off,
            sched_orig,
            sched_patched,
        )
    )

    for idx, (h_off, orig_5, state) in enumerate(ping_hooks):
        tag = "exhausted" if state == 2 else f"failed #{idx + 1}"
        p_patched = encode_jmp_rel32(pe.off_to_va(h_off), code_va + lbl_offs[f".ping_{idx}"])
        sites.append(
            PatchSite(
                "cache-keepalive",
                f"modelapiccpa.(*keepAlives).ping -> publish {tag} telemetry",
                pe.off_to_va(h_off),
                h_off,
                orig_5,
                p_patched,
            )
        )

    stop_patched = encode_jmp_rel32(pe.off_to_va(stop_hook_off), code_va + lbl_offs[".stop_hook"])
    sites.append(
        PatchSite(
            "cache-keepalive",
            "modelapiccpa.(*keepAlives).stopLocked -> clear keepalive telemetry",
            pe.off_to_va(stop_hook_off),
            stop_hook_off,
            stop_orig_5,
            stop_patched,
        )
    )

    orig_sf = struct.pack("<QQ", orig_internal_name_va, orig_internal_type_va)
    patched_sf = struct.pack("<QQ", abi_name_va, int_type_va)
    if last_nm == "statusLineDataInternal" and bytes(data[last_slot_off : last_slot_off + 16]) != orig_sf:
        raise RuntimeError("*types.StatusLineData trailing StructField pointers changed")
    sites.append(
        PatchSite(
            "cache-keepalive",
            'types.StatusLineData -> expose CacheKeepalive `json:"cache_keepalive,omitempty"`',
            pe.off_to_va(last_slot_off),
            last_slot_off,
            orig_sf,
            patched_sf,
        )
    )

    bsl_patched = encode_jmp_rel32(pe.off_to_va(bsl_hook_off), code_va + lbl_offs[".bsl_hook"])
    sites.append(
        PatchSite(
            "cache-keepalive",
            "store.BuildStatusLineData -> populate StatusLineData.CacheKeepalive",
            pe.off_to_va(bsl_hook_off),
            bsl_hook_off,
            bsl_orig_5,
            bsl_patched,
        )
    )

    return tuple(sites)


KEEPALIVE_STOCK_INTERVAL_NS = 270 * 1_000_000_000  # 4m30s (0x3EDD410C00)
KEEPALIVE_TUNED_INTERVAL_NS = 210 * 1_000_000_000  # 3m30s (0x30E4F9B400)


def _resolve_keepalive_interval_sites(
    data: bytes | bytearray, pe: PEInfo, funcs: dict[str, tuple[int, int]]
) -> tuple[PatchSite, ...]:
    """Tighten `scheduleNextPingLocked` idle touch interval from 270s (4m30s) to 210s (3m30s)."""
    sched_start, sched_end = funcs["scheduleNextPingLocked"]
    stock_ins = b"\x48\xbf" + struct.pack("<Q", KEEPALIVE_STOCK_INTERVAL_NS)
    patched_ins = b"\x48\xbf" + struct.pack("<Q", KEEPALIVE_TUNED_INTERVAL_NS)

    stock_hits = find_all(data, stock_ins, (sched_start, sched_end))
    patched_hits = find_all(data, patched_ins, (sched_start, sched_end))
    if len(stock_hits) + len(patched_hits) != 1:
        raise RuntimeError(
            f"scheduleNextPingLocked: expected 1 270s/210s interval movabs, "
            f"found stock={len(stock_hits)} patched={len(patched_hits)}"
        )
    off = stock_hits[0] if stock_hits else patched_hits[0]
    # Sanity-check that `call <time.Time.Add>` (`0xe8`) sits within 8 bytes after the 10-byte movabs.
    if 0xE8 not in data[off + 10 : min(sched_end, off + 18)]:
        raise RuntimeError(f"scheduleNextPingLocked: expected time.Time.Add call after interval load at {hex(off)}")

    return (
        PatchSite(
            "keepalive-interval",
            "modelapiccpa.(*keepAlives).scheduleNextPingLocked -> tighten keepalive interval 270s -> 210s",
            pe.off_to_va(off),
            off,
            stock_ins,
            patched_ins,
        ),
    )
