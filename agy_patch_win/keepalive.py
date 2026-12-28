"""Windows x86-64 resolver for native `modelapiccpa.(*KeepAliveSession)` keepalive & 52-bit telemetry."""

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


def _enc_store_rax_rsp(sp: int) -> bytes:
    return b"\x48\x89\x44\x24" + bytes([sp]) if sp < 0x80 else b"\x48\x89\x84\x24" + struct.pack("<I", sp)


def _enc_load_rax_rsp(sp: int) -> bytes:
    return b"\x48\x8b\x44\x24" + bytes([sp]) if sp < 0x80 else b"\x48\x8b\x84\x24" + struct.pack("<I", sp)


def _enc_load_rdx_rsp(sp: int) -> bytes:
    return b"\x48\x8b\x54\x24" + bytes([sp]) if sp < 0x80 else b"\x48\x8b\x94\x24" + struct.pack("<I", sp)


def _enc_load_rsi_rsp(sp: int) -> bytes:
    return b"\x48\x8b\x74\x24" + bytes([sp]) if sp < 0x80 else b"\x48\x8b\xb4\x24" + struct.pack("<I", sp)


def _enc_load_r11_rsp(sp: int) -> bytes:
    return b"\x4c\x8b\x5c\x24" + bytes([sp]) if sp < 0x80 else b"\x4c\x8b\x9c\x24" + struct.pack("<I", sp)


def _enc_store_rbx_rsp(sp: int) -> bytes:
    return b"\x48\x89\x5c\x24" + bytes([sp]) if sp < 0x80 else b"\x48\x89\x9c\x24" + struct.pack("<I", sp)


def _parse_load_rsp(data: bytes | bytearray, end_off: int, reg_op_disp8: bytes, reg_op_disp32: bytes) -> tuple[int, int]:
    """Parse `mov reg, [rsp+disp]` ending at `end_off`; return `(start_off, disp)`."""
    if end_off >= 5 and bytes(data[end_off - 5 : end_off - 1]) == reg_op_disp8:
        return end_off - 5, data[end_off - 1]
    if end_off >= 8 and bytes(data[end_off - 8 : end_off - 4]) == reg_op_disp32:
        return end_off - 8, struct.unpack_from("<I", data, end_off - 4)[0]
    raise RuntimeError(f"Expected mov reg, [rsp+disp] ending at {hex(end_off)}")


def _resolve_keepalive_sites(
    data: bytes | bytearray, pe: PEInfo, funcs: dict[str, tuple[int, int]]
) -> tuple[PatchSite, ...]:
    """Unify OAuth + local gateway onto native `modelapiccpa.(*KeepAliveSession)` and export 52-bit telemetry."""
    sites: list[PatchSite] = []

    # 1. Gateway SessionId preservation
    set_role_va = pe.off_to_va(funcs["setToolResultRoleToUser"][0])
    off_gw, orig_gw, patched_gw = _locate_gateway_guard(data, pe, funcs["buildGatewayHTTPRequest"], set_role_va)
    sites.append(
        PatchSite(
            "cache-keepalive",
            "codeassistclient.buildGatewayHTTPRequest -> preserve SessionId on gateway requests",
            pe.off_to_va(off_gw),
            off_gw,
            orig_gw,
            patched_gw,
        )
    )

    # 2. Skip keepalive registration for all subagents (`parent_cascade_id != ""`) in `keepAliveTrajectoryID`.
    sub_bounds = funcs["keepAliveTrajectoryID"]
    sub_hits: list[tuple[int, int]] = []
    for o in find_all(data, b"\x48\x83\x78\x08\x06\x0f\x85", sub_bounds):
        # Verify `"work"` (`6b 72 6f 77`) and `"er"` (`72 65`) checks follow immediately.
        if (
            o + 32 <= sub_bounds[1]
            and data[o + 11 : o + 14] == b"\x48\x8b\x10"
            and b"work" in data[o + 14 : o + 24]
            and b"er" in data[o + 24 : o + 34]
        ):
            early_ret = o + 11 + struct.unpack_from("<i", data, o + 7)[0]
            sub_hits.append((o, early_ret))
    if not sub_hits:
        # Idempotent check on already-patched binary: `e9 <rel32>` right before `0f 85 <rel32> 48 8b 10 ... work`.
        for o in find_all(data, b"\x0f\x85", sub_bounds):
            if (
                o >= sub_bounds[0] + 5
                and data[o - 5] == 0xE9
                and data[o + 6 : o + 9] == b"\x48\x8b\x10"
                and b"work" in data[o + 9 : o + 19]
            ):
                early_ret = o + 6 + struct.unpack_from("<i", data, o + 2)[0]
                if decode_rel32(data, o - 5, pe.off_to_va(o - 5), 0xE9) == pe.off_to_va(early_ret):
                    sub_hits.append((o - 5, early_ret))
    if len(sub_hits) != 1:
        raise RuntimeError(f"modelapiccpa.keepAliveTrajectoryID: expected 1 parent_cascade_id worker guard, found {len(sub_hits)}")
    sub_skip_off, sub_early_ret = sub_hits[0]
    sub_skip_patched = encode_jmp_rel32(pe.off_to_va(sub_skip_off), pe.off_to_va(sub_early_ret))
    sites.append(
        PatchSite(
            "cache-keepalive",
            "modelapiccpa.keepAliveTrajectoryID -> skip keepalive on all subagents (parent_cascade_id set)",
            pe.off_to_va(sub_skip_off),
            sub_skip_off,
            b"\x48\x83\x78\x08\x06",
            sub_skip_patched,
        )
    )

    # 3. `KeepAliveSession.startRequest`: custom-gateway placeholder model guard & NOP `call trimLastBlock`.
    ph_base, ph_count = _extract_placeholder_range(data, funcs["buildResponseFromAdminModelList"], pe=pe)
    start_bounds = funcs["keepAliveSessionStartRequest"]
    traj_calls = find_calls_to(data, pe, start_bounds, pe.off_to_va(sub_bounds[0]))
    if len(traj_calls) != 1:
        raise RuntimeError(f"KeepAliveSession.startRequest: expected 1 keepAliveTrajectoryID call, found {len(traj_calls)}")
    tc = traj_calls[0]
    # Prologue spills: `mov [rsp+req_sp], rdi` (`48 89 bc 24 <u32>`) and `mov [rsp+stream_req_sp], rsi` (`48 89 b4 24 <u32>`).
    rdi_spills = find_all(data, b"\x48\x89\xbc\x24", (start_bounds[0], tc))
    rsi_spills = find_all(data, b"\x48\x89\xb4\x24", (start_bounds[0], tc))
    if len(rdi_spills) != 1 or len(rsi_spills) != 1:
        raise RuntimeError(f"KeepAliveSession.startRequest: unexpected prologue spills rdi={len(rdi_spills)} rsi={len(rsi_spills)}")
    req_sp = struct.unpack_from("<I", data, rdi_spills[0] + 4)[0]
    stream_req_sp = struct.unpack_from("<I", data, rsi_spills[0] + 4)[0]
    if stream_req_sp != req_sp + 8:
        raise RuntimeError(f"KeepAliveSession.startRequest: unexpected req/stream_req spill offsets {hex(req_sp)}/{hex(stream_req_sp)}")

    # After keepAliveTrajectoryID: `test rcx, rcx; jg mg_hook; mov edx, 1; jmp short tbz` (`48 85 c9 7f 07 ba 01 00 00 00 eb`)
    mp_hits = find_all(data, b"\x48\x85\xc9\x7f\x07\xba\x01\x00\x00\x00\xeb", (tc + 5, min(start_bounds[1], tc + 0x50)))
    if len(mp_hits) != 1:
        raise RuntimeError(f"KeepAliveSession.startRequest: expected 1 maxPings<=0 stopLocked gate, found {len(mp_hits)}")
    stop_flag_off = mp_hits[0] + 5   # `mov edx, 1; jmp short tbz`
    mg_hook_off = mp_hits[0] + 12    # 8B `mov rsi, [rsp+req_sp]` (`48 8b b4 24 <req_sp>`)
    mg_orig_load = b"\x48\x8b\xb4\x24" + struct.pack("<I", req_sp)
    if bytes(data[mg_hook_off : mg_hook_off + 8]) != mg_orig_load and not (
        data[mg_hook_off] == 0xE9 and data[mg_hook_off + 5 : mg_hook_off + 8] == nops(3)
    ):
        raise RuntimeError(
            f"KeepAliveSession.startRequest: unexpected bytes at model guard hook: {bytes(data[mg_hook_off : mg_hook_off + 8]).hex()}"
        )

    tlb_start, tlb_end = funcs["trimLastBlock"]
    tlb_va = pe.off_to_va(tlb_start)
    cave_va = tlb_va
    cave_end_va = pe.off_to_va(tlb_end)
    tlb_calls = find_calls_to(data, pe, start_bounds, tlb_va)
    if len(tlb_calls) == 1:
        tlb_call_off = tlb_calls[0]
        tlb_orig = encode_call_rel32(pe.off_to_va(tlb_call_off), tlb_va)
    else:
        anchor = b"\x90" * 5 + b"\x48\x8b\x8c\x24" + struct.pack("<I", stream_req_sp)
        hits = find_all(data, anchor, start_bounds)
        if len(hits) != 1:
            raise RuntimeError(f"KeepAliveSession.startRequest: expected 1 trimLastBlock site, found calls={len(tlb_calls)} nops={len(hits)}")
        tlb_call_off = hits[0]
        tlb_orig = encode_call_rel32(pe.off_to_va(tlb_call_off), tlb_va)
    sites.append(
        PatchSite(
            "cache-keepalive",
            "modelapiccpa.(*KeepAliveSession).startRequest -> skip trimLastBlock (preserve prompt prefix)",
            pe.off_to_va(tlb_call_off),
            tlb_call_off,
            tlb_orig,
            nops(5),
        )
    )

    # 4. Reserve 2 adjacent unused `halloween` `.noptrbss` uint64 globals (`g_hash`, `g_val`).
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

    # 5. Go reflection metadata for `*modelapiccpa.KeepAliveSession`, `*modelapiccpa.keepAlive`, `*types.StatusLineData`.
    _, _, _, sess_fields = go_struct_type(data, pe, "*modelapiccpa.KeepAliveSession")
    sess_map = {nm: boff for _, nm, _, _, boff in sess_fields}
    if "active" not in sess_map or not (0 <= sess_map["active"] < 0x80):
        raise RuntimeError(f"*modelapiccpa.KeepAliveSession missing/wide active field: {sess_map}")
    sess_active_off = sess_map["active"]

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

    # 6. Locate `ccpaGenerate` hooks: nil FeatureProvider, stop-on-close guard, split-claude guard.
    gen_start, gen_end = funcs["ccpaGenerate"]
    kp_start, kp_end = funcs["keepAlivePings"]
    kp_va = pe.off_to_va(kp_start)
    kp_calls = find_calls_to(data, pe, (gen_start, gen_end), kp_va)
    if len(kp_calls) != 1:
        raise RuntimeError(f"modelapiccpa.(*Client).Generate: expected 1 keepAlivePings call, found {len(kp_calls)}")
    kp_call = kp_calls[0]

    fp_data_load_off, fp_data_sp = _parse_load_rsp(data, kp_call, b"\x48\x8b\x5c\x24", b"\x48\x8b\x9c\x24")
    fp_itab_load_off, fp_itab_sp = _parse_load_rsp(data, fp_data_load_off, b"\x48\x8b\x44\x24", b"\x48\x8b\x84\x24")

    # Session nil check before `fp_itab_load_off`: `mov rdx, [rsp+sess_sp]; test rdx, rdx; jne fp_itab_load_off`
    sess_check_hits = [
        o
        for o in range(max(gen_start, fp_itab_load_off - 0x20), fp_itab_load_off - 5)
        if data[o : o + 3] == b"\x48\x85\xd2"
        and (dec := decode_jcc_target(data, o + 3, pe.off_to_va(o + 3))) is not None
        and dec[0] == 5
        and dec[2] == pe.off_to_va(fp_itab_load_off)
    ]
    if len(sess_check_hits) != 1:
        raise RuntimeError(f"modelapiccpa.(*Client).Generate: expected 1 KeepAliveSession check before keepAlivePings, found {len(sess_check_hits)}")
    session_check_off, _ = _parse_load_rsp(data, sess_check_hits[0], b"\x48\x8b\x54\x24", b"\x48\x8b\x94\x24")
    if data[session_check_off - 4 : session_check_off - 1] != b"\x88\x44\x24":
        raise RuntimeError("modelapiccpa.(*Client).Generate: expected `mov [rsp+retry_sp], al` before session check")
    retry_sp = data[session_check_off - 1]

    # Locate nil FeatureProvider skip block: `test rax, rax; jne <spills>` where `<spills>` starts with fp_data & fp_itab stores.
    fp_spills_seq = _enc_store_rbx_rsp(fp_data_sp) + _enc_store_rax_rsp(fp_itab_sp)
    spill_hits = find_all(data, fp_spills_seq, (gen_start, session_check_off))
    if len(spill_hits) != 1:
        raise RuntimeError(f"modelapiccpa.(*Client).Generate: expected 1 FeatureProvider spill block, found {len(spill_hits)}")
    nil_body_end = spill_hits[0]
    nil_fp_off: int | None = None
    for cand in range(max(gen_start, nil_body_end - 20), nil_body_end - 6):
        if data[cand : cand + 3] == b"\x48\x85\xc0":
            dec = decode_jcc_target(data, cand + 3, pe.off_to_va(cand + 3))
            if dec is not None and dec[0] == 5 and dec[2] == pe.off_to_va(nil_body_end):
                nil_fp_off = cand + 3 + dec[1]
                break
    if nil_fp_off is None or nil_body_end - nil_fp_off < 6:
        raise RuntimeError("modelapiccpa.(*Client).Generate: nil FeatureProvider skip block not found")
    nil_fp_span = nil_body_end - nil_fp_off

    # Guard 1 (`claude-keepalive-stop-on-close`) & Guard 2 (`split-claude-system-prompt`)
    def _find_flag_guard(flag_bytes: bytes, scan_lo: int, scan_hi: int, label: str) -> tuple[int, int, int, int]:
        leas = [
            o
            for o, rex, modrm, tva in find_rip_leas(data, pe, (scan_lo, scan_hi))
            if rex == 0x48
            and modrm == 0x1D
            and (toff := pe.try_va_to_off(tva)) is not None
            and bytes(data[toff : toff + len(flag_bytes)]) == flag_bytes
        ]
        if len(leas) != 1:
            raise RuntimeError(f"modelapiccpa.(*Client).Generate: expected 1 {label} LEA, found {len(leas)}")
        lea_off = leas[0]
        fp_data_ld = _enc_load_rax_rsp(fp_data_sp)
        resume_off = lea_off - len(fp_data_ld)
        if bytes(data[resume_off:lea_off]) != fp_data_ld:
            raise RuntimeError(f"modelapiccpa.(*Client).Generate: unexpected instruction before {label} LEA")
        fp_itab_ld = _enc_load_rdx_rsp(fp_itab_sp)
        span = len(fp_itab_ld) + 4  # `mov rdx, [rsp+fp_itab_sp]` + `mov rdx, [rdx+getbool_off]` (4B)
        hook_off = resume_off - span
        if data[hook_off] == 0xE9:
            tgt_va = decode_rel32(data, hook_off, pe.off_to_va(hook_off), 0xE9)
            if tgt_va is None or not (cave_va <= tgt_va < cave_end_va):
                raise RuntimeError(f"modelapiccpa.(*Client).Generate: invalid {label} guard jmp")
            tgt_off = pe.va_to_off(tgt_va)
            gb_idx = data.find(b"\x48\x8b\x52", tgt_off, min(tlb_end, tgt_off + 32))
            if gb_idx < 0:
                raise RuntimeError(f"modelapiccpa.(*Client).Generate: failed to recover GetBool offset for {label}")
            getbool_off = data[gb_idx + 3]
        else:
            if bytes(data[hook_off : hook_off + len(fp_itab_ld)]) != fp_itab_ld or data[resume_off - 4 : resume_off - 1] != b"\x48\x8b\x52":
                raise RuntimeError(f"modelapiccpa.(*Client).Generate: unexpected stock {label} itab load")
            getbool_off = data[resume_off - 1]
        return hook_off, span, resume_off, getbool_off

    sc_hook_off, sc_span, sc_resume_off, getbool_off = _find_flag_guard(
        b"claude-keepalive-stop-on-close", kp_call + 5, min(gen_end, kp_call + 0x40), "stop-on-close"
    )
    # `test rax, rax; jg ...; xor ecx, ecx` sits immediately after `call keepAlivePings`.
    if data[kp_call + 5 : kp_call + 12] != b"\x48\x85\xc0\x7f\x04\x31\xc9":
        raise RuntimeError("modelapiccpa.(*Client).Generate: unexpected `test rax, rax; jg; xor ecx, ecx` after keepAlivePings")
    stop_close_false_off = kp_call + 10

    sp_hook_off, sp_span, sp_resume_off, sp_getbool_off = _find_flag_guard(
        b"split-claude-system-prompt", sc_resume_off + 8, min(gen_end, sc_resume_off + 0x70), "split-claude"
    )
    if sp_getbool_off != getbool_off:
        raise RuntimeError("modelapiccpa.(*Client).Generate: mismatched GetBool vtable offset")
    done_hits = find_all(data, b"\x0f\xb6\x44\x24" + bytes([retry_sp]), (sp_resume_off + 8, min(gen_end, sp_resume_off + 0x50)))
    if len(done_hits) != 1:
        raise RuntimeError(f"modelapiccpa.(*Client).Generate: expected 1 post-split retry reload, found {len(done_hits)}")
    split_done_off = done_hits[0]

    # 7. `keepAlivePings`: keep exact stock call return PC (`ff d2 + 2`).
    kp_ffd2 = [o for o in range(kp_start, kp_end - 2) if data[o : o + 2] == b"\xff\xd2"]
    if kp_ffd2:
        kp_env_call_off = kp_ffd2[0] + 2 - 5
    else:
        getenv_calls_in_kp = find_calls_to(data, pe, (kp_start, kp_end), pe.off_to_va(funcs["osGetenv"][0]))
        if len(getenv_calls_in_kp) != 1:
            raise RuntimeError("keepAlivePings: neither stock `call rdx` nor patched `call os.Getenv` found")
        kp_env_call_off = getenv_calls_in_kp[0]
    sub_rsp_idx = data.find(b"\x48\x83\xec", kp_start, kp_start + 0x20)
    if sub_rsp_idx < 0:
        raise RuntimeError("keepAlivePings: sub rsp, imm8 prologue not found")
    kp_body_start = sub_rsp_idx + 4
    kp_rets = [o for o in range(kp_env_call_off + 5, kp_end - 2) if data[o : o + 2] == b"\xc9\xc3"]
    if not kp_rets:
        raise RuntimeError("keepAlivePings: no epilogue leave;ret found after call")
    kp_epi_off = kp_rets[-1]

    # 8. `KeepAliveSession.scheduleNextPingLocked`: prologue spills (`sess`, `ka`) + tail hook.
    sched_start, sched_end = funcs["keepAliveSessionScheduleNextPingLocked"]
    sched_epi = [
        o
        for o in range(sched_start, sched_end - 6)
        if data[o : o + 6] == sched_orig or (data[o] == 0xE9 and data[o + 5] == 0x90)
    ]
    if len(sched_epi) != 1:
        raise RuntimeError(f"KeepAliveSession.scheduleNextPingLocked: expected 1 epilogue hook site, found {len(sched_epi)}")
    sched_hook_off = sched_epi[0]
    sched_rax = find_all(data, b"\x48\x89\x44\x24", (sched_start, sched_start + 0x30))
    sched_rbx = find_all(data, b"\x48\x89\x5c\x24", (sched_start, sched_start + 0x30))
    if not sched_rax or not sched_rbx:
        raise RuntimeError("KeepAliveSession.scheduleNextPingLocked: missing prologue sess/ka spill slots")
    sched_sess_sp = data[sched_rax[0] + 4]
    sched_ka_sp = data[sched_rbx[0] + 4]

    # 9. `KeepAliveSession.ping`: prologue spills (`sess`, `ka`) & 4 `stopLocked` exit hooks.
    ping_start, ping_end = funcs["keepAliveSessionPing"]
    sub_ping = data.find(b"\x48\x81\xec", ping_start, ping_start + 0x30)
    if sub_ping < 0:
        raise RuntimeError("KeepAliveSession.ping: missing sub rsp, imm32")
    ping_frame = struct.unpack_from("<I", data, sub_ping + 3)[0]
    p_rax = find_all(data, b"\x48\x89\x84\x24", (ping_start, ping_start + 0x40))
    p_rbx = find_all(data, b"\x48\x89\x9c\x24", (ping_start, ping_start + 0x40))
    if not p_rax or not p_rbx:
        raise RuntimeError("KeepAliveSession.ping: missing prologue sess/ka spill slots")
    p_sess_rbp = struct.unpack_from("<I", data, p_rax[0] + 4)[0] - ping_frame
    p_ka_rbp = struct.unpack_from("<I", data, p_rbx[0] + 4)[0] - ping_frame
    if not (-128 <= p_sess_rbp <= 127 and -128 <= p_ka_rbp <= 127):
        raise RuntimeError(f"KeepAliveSession.ping: rbp offsets out of int8 range ({p_sess_rbp}, {p_ka_rbp})")

    stop_start, stop_end = funcs["keepAliveSessionStopLocked"]
    stop_va = pe.off_to_va(stop_start)
    ping_stops = find_calls_to(data, pe, (ping_start, ping_end), stop_va)
    if len(ping_stops) != 4:
        raise RuntimeError(f"KeepAliveSession.ping: expected 4 stopLocked calls, found {len(ping_stops)}")
    left_write_needle = b"\x48\x89\x53" + bytes([left_off])  # `mov [rbx+left_off], rdx`
    ping_hooks: list[tuple[int, bytes, int]] = []
    for call_off in ping_stops:
        cand_off = call_off + 5
        if data[cand_off : cand_off + 2] == b"\x90\x90":
            cand_off += 2
        if data[cand_off] == 0xE9:
            tgt_va = decode_rel32(data, cand_off, pe.off_to_va(cand_off), 0xE9)
            if tgt_va is None or not (cave_va <= tgt_va < cave_end_va):
                raise RuntimeError("KeepAliveSession.ping: unexpected jmp at exit hook")
            tgt_off = pe.va_to_off(tgt_va)
            resume_target = pe.off_to_va(cand_off + 5)
            orig_5 = None
            for k in range(tgt_off + 10, min(tlb_end - 5, tgt_off + 80)):
                if data[k] == 0xE9 and decode_rel32(data, k, pe.off_to_va(k), 0xE9) == resume_target:
                    orig_5 = bytes(data[k - 5 : k])
                    break
            if orig_5 is None:
                raise RuntimeError("KeepAliveSession.ping: failed to recover original 5B from existing stub")
        else:
            orig_5 = bytes(data[cand_off : cand_off + 5])
            if orig_5[0] not in (0xBB, 0xC6):
                raise RuntimeError(f"KeepAliveSession.ping: unexpected 5B instruction at exit hook: {orig_5.hex()}")
        is_exhausted = data.find(left_write_needle, max(ping_start, call_off - 0x28), call_off) != -1
        ping_hooks.append((cand_off, orig_5, 2 if is_exhausted else 3))
    if sum(1 for _, _, st in ping_hooks if st == 2) != 1:
        raise RuntimeError(f"KeepAliveSession.ping: expected 1 exhausted + 3 failed exits, got {[st for _, _, st in ping_hooks]}")

    # 10. `KeepAliveSession.stopLocked`: hook entry `mov rcx, [rax+active_off]; test rcx, rcx` (7B) to clear both hit & miss exits.
    stop_orig_7 = b"\x48\x8b\x48" + bytes([sess_active_off]) + b"\x48\x85\xc9"
    sub_stop = data.find(b"\x48\x83\xec", stop_start, stop_start + 0x20)
    if sub_stop < 0:
        raise RuntimeError("KeepAliveSession.stopLocked: missing sub rsp, imm8 prologue")
    stop_hook_off = sub_stop + 4
    if bytes(data[stop_hook_off : stop_hook_off + 7]) != stop_orig_7 and not (
        data[stop_hook_off] == 0xE9 and data[stop_hook_off + 5 : stop_hook_off + 7] == nops(2)
    ):
        raise RuntimeError(
            f"KeepAliveSession.stopLocked: unexpected entry bytes {bytes(data[stop_hook_off : stop_hook_off + 7]).hex()}"
        )

    # 11. `BuildStatusLineData` single exit (`mov rax, rcx; leave; ret`).
    bsl_start, bsl_end = funcs["BuildStatusLineData"]
    bsl_hits = find_all(data, bytes.fromhex("4889c8c9c3"), (bsl_start, bsl_end))
    if len(bsl_hits) == 1:
        bsl_hook_off = bsl_hits[0]
    else:
        bsl_jmp_hits = [
            o
            for o in range(bsl_start, bsl_end - 5)
            if data[o] == 0xE9 and (t := decode_rel32(data, o, pe.off_to_va(o), 0xE9)) is not None and cave_va <= t < cave_end_va
        ]
        if len(bsl_jmp_hits) != 1:
            raise RuntimeError(
                f"BuildStatusLineData: expected 1 epilogue hook site, found stock={len(bsl_hits)} patched={len(bsl_jmp_hits)}"
            )
        bsl_hook_off = bsl_jmp_hits[0]
    bsl_orig_5 = bytes.fromhex("4889c8c9c3")

    # 12. Assemble everything inside `trimLastBlock` cave (zero `call` instructions -> zero unmapped PCs).
    # Pointer-keyed `.writer_common` convention:
    #   Inputs : rsi = *KeepAliveSession, r11 = *keepAlive (unused if r10d==0), r10d = state (0..3), r9 = return VA
    #   Clobbers: rax, rbx, rcx, rdx, rsi, rdi, r8 (NEVER touches r9, r10, r11, rbp, rsp, r12..r15!)
    wall_to_int = 0xDD7B17F80
    unix_to_int = 0xE7791F700
    env_bytes = b"AGY_CACHE_MAX_TOUCHES\x00"
    field_name = b"CacheKeepalive"
    field_tag = b'json:"cache_keepalive,omitempty"'
    abi_name_bytes = bytes([0x03, len(field_name)]) + field_name + bytes([len(field_tag)]) + field_tag

    env_off = tlb_start
    env_va = pe.off_to_va(env_off)
    env_padded = env_bytes + b"\x00" * ((4 - len(env_bytes) % 4) % 4)
    abi_off = env_off + len(env_padded)
    abi_name_va = pe.off_to_va(abi_off)
    abi_padded = abi_name_bytes + b"\x00" * ((4 - len(abi_name_bytes) % 4) % 4)
    code_va = abi_name_va + len(abi_padded)

    ops: list = [
        # --- Entry 0: ccpaGenerate nil FeatureProvider -> clear spills & retry flag, jump to session check ---
        ".ccpa_nil",
        bytes.fromhex("31c0"),                                          # xor eax, eax
        _enc_store_rax_rsp(fp_itab_sp),                                 # mov [rsp+fp_itab_sp], rax
        _enc_store_rax_rsp(fp_data_sp),                                 # mov [rsp+fp_data_sp], rax
        b"\xc6\x44\x24" + bytes([retry_sp, 0]),                         # mov byte ptr [rsp+retry_sp], 0
        ("jmp32", pe.off_to_va(session_check_off)),

        # --- Entry 0b: ccpaGenerate stop-on-close nil-FeatureProvider guard ---
        ".stop_close_guard",
        _enc_load_rdx_rsp(fp_itab_sp),                                  # mov rdx, [rsp+fp_itab_sp]
        bytes.fromhex("4885d2"),                                        # test rdx, rdx
        ("jcc32", 0x4, pe.off_to_va(stop_close_false_off)),             # je stop_close_false
        b"\x48\x8b\x52" + bytes([getbool_off]),                         # mov rdx, [rdx+getbool_off]
        ("jmp32", pe.off_to_va(sc_resume_off)),

        # --- Entry 0c: ccpaGenerate split-claude-system-prompt nil-FeatureProvider guard ---
        ".split_guard",
        _enc_load_rdx_rsp(fp_itab_sp),                                  # mov rdx, [rsp+fp_itab_sp]
        bytes.fromhex("4885d2"),                                        # test rdx, rdx
        ("jcc32", 0x4, pe.off_to_va(split_done_off)),                   # je split_done
        b"\x48\x8b\x52" + bytes([getbool_off]),                         # mov rdx, [rdx+getbool_off]
        ("jmp32", pe.off_to_va(sp_resume_off)),

        # --- Entry 0d: KeepAliveSession.startRequest custom-gateway placeholder model guard ---
        ".model_guard",
        _enc_load_rdx_rsp(stream_req_sp),                               # mov rdx, [rsp+stream_req_sp]
        bytes.fromhex("4885d2"),                                        # test rdx, rdx
        ("jcc8", 0x4, ".mg_resume"),                                    # je .mg_resume
        bytes.fromhex("8b12"),                                          # mov edx, dword ptr [rdx]
        b"\x81\xea" + struct.pack("<I", ph_base),                       # sub edx, ph_base
        b"\x83\xfa" + bytes([ph_count]),                                # cmp edx, ph_count
        ("jcc32", 0x2, pe.off_to_va(stop_flag_off)),                    # jb stop_flag_off
        ".mg_resume",
        mg_orig_load,                                                   # mov rsi, [rsp+req_sp]
        ("jmp32", pe.off_to_va(mg_hook_off + 8)),

        # --- Entry 1: KeepAliveSession.scheduleNextPingLocked tail hook ---
        ".sched_hook",
        sched_store,                                                    # mov [rcx+stopTimer], rax
        _enc_load_rsi_rsp(sched_sess_sp),                               # mov rsi, [rsp+sched_sess_sp]
        _enc_load_r11_rsp(sched_ka_sp),                                 # mov r11, [rsp+sched_ka_sp]
        b"\x41\xba" + struct.pack("<I", 1),                             # mov r10d, 1 (LIVE)
        ("lea64", (0x4C, 0x0D), ".plain_ret"),                          # lea r9, [rip -> .plain_ret]
        ("jmp32", ".writer_common"),
        ".plain_ret",
        bytes.fromhex("c9c3"),                                          # leave; ret
    ]

    # --- Entry 2..5: KeepAliveSession.ping 4 exit hooks (post-stopLocked call: no live GPRs) ---
    for idx, (h_off, orig_5, state) in enumerate(ping_hooks):
        resume_va = pe.off_to_va(h_off + 5)
        ops += [
            f".ping_{idx}",
            b"\x41\xba" + struct.pack("<I", state),                     # mov r10d, state (2 or 3)
            ("lea64", (0x4C, 0x0D), f".ping_res_{idx}"),
            ("jmp8", ".ping_common"),
            f".ping_res_{idx}",
            orig_5,
            ("jmp32", resume_va),
        ]

    ops += [
        ".ping_common",
        b"\x48\x8b\x75" + struct.pack("<b", p_sess_rbp),                # mov rsi, [rbp+p_sess_rbp]
        b"\x4c\x8b\x5d" + struct.pack("<b", p_ka_rbp),                  # mov r11, [rbp+p_ka_rbp]
        ("jmp8", ".writer_common"),

        # --- Entry 6: KeepAliveSession.stopLocked entry hook (zero stack touch; rdi unused by .writer_common) ---
        ".stop_hook",
        bytes.fromhex("4889c7"),                                        # mov rdi, rax (preserve receiver)
        bytes.fromhex("4889c6"),                                        # mov rsi, rax (*KeepAliveSession)
        bytes.fromhex("4531d2"),                                        # xor r10d, r10d (state = 0 CLEAR)
        ("lea64", (0x4C, 0x0D), ".stop_res"),
        ("jmp8", ".writer_common"),
        ".stop_res",
        bytes.fromhex("4889f8"),                                        # mov rax, rdi (restore receiver)
        stop_orig_7,                                                    # mov rcx, [rax+active]; test rcx, rcx
        ("jmp32", pe.off_to_va(stop_hook_off + 7)),

        # --- Common pointer-keyed telemetry writer ---
        ".writer_common",
        bytes.fromhex("4885f6"),                                        # test rsi, rsi
        ("jcc8", 0x4, ".w_ret"),                                        # je .w_ret
        bytes.fromhex("4889f048c1e82031f0"),                            # mov rax, rsi; shr rax, 32; xor eax, esi
        bytes.fromhex("85c07502ffc0"),                                  # test eax, eax; jne +2; inc eax
        bytes.fromhex("4585d2"),                                        # test r10d, r10d
        ("jcc8", 0x5, ".w_nonclear"),                                   # jne .w_nonclear
        ("rip_mem", b"\x39\x05", g_hash_va),                            # cmp dword ptr [rip -> g_hash], eax
        ("jcc8", 0x5, ".w_ret"),                                        # jne .w_ret
        bytes.fromhex("31c0"),                                          # xor eax, eax
        ("rip_mem", b"\x48\x89\x05", g_val_va),                         # mov qword ptr [rip -> g_val], rax
        ".w_ret",
        bytes.fromhex("41ffe1"),                                        # jmp r9
        ".w_nonclear",
        bytes.fromhex("4d85db"),                                        # test r11, r11
        ("jcc8", 0x4, ".w_ret"),                                        # je .w_ret
        bytes.fromhex("4183fa01"),                                      # cmp r10d, 1 (only LIVE latches)
        ("jcc8", 0x5, ".w_verify"),                                     # jne .w_verify
        b"\x49\x8b\x4b" + bytes([sent_off]),                            # mov rcx, [r11 + sent_off]
        bytes.fromhex("4885c9"),                                        # test rcx, rcx
        ("jcc8", 0x5, ".w_verify"),                                     # jne .w_verify
        ("rip_mem", b"\x89\x05", g_hash_va),                            # mov dword ptr [rip -> g_hash], eax
        ("jmp8", ".w_pack"),
        ".w_verify",
        ("rip_mem", b"\x39\x05", g_hash_va),                            # cmp dword ptr [rip -> g_hash], eax
        ("jcc8", 0x5, ".w_ret"),                                        # jne .w_ret
        ".w_pack",
        b"\x49\x8b\x43" + bytes([ref_off]),                             # mov rax, [r11 + ref_off] (wall)
        b"\x49\x8b\x53" + bytes([ref_off + 8]),                         # mov rdx, [r11 + ref_off + 8] (ext)
        bytes.fromhex("4885c0"),                                        # test rax, rax
        ("jcc8", 0x9, ".w_nomono"),                                     # jns .w_nomono
        bytes.fromhex("48d1e048c1e81f"),                                # (wall << 1) >> 31
        b"\x48\xba" + struct.pack("<Q", wall_to_int),
        bytes.fromhex("4801c2"),                                        # add rdx, rax
        ".w_nomono",
        b"\x48\xb8" + struct.pack("<Q", unix_to_int),
        bytes.fromhex("4829c2"),                                        # sub rdx, unix_to_int
        bytes.fromhex("4885d2"),                                        # test rdx, rdx
        ("jcc8", 0x9, ".w_ts_nonneg"),                                  # jns
        bytes.fromhex("31d2"),                                          # xor edx, edx
        ".w_ts_nonneg",
        b"\x48\xb8" + struct.pack("<Q", 0x3FFFFFFFF),
        bytes.fromhex("4821c2"),                                        # and rdx, 0x3ffffffff
        b"\x49\x8b\x4b" + bytes([sent_off]),                            # mov rcx, [r11 + sent_off]
        bytes.fromhex("4885c9"),                                        # test rcx, rcx
        ("jcc8", 0xD, ".w_s_pos"),                                      # jge
        bytes.fromhex("31c9"),
        ".w_s_pos",
        bytes.fromhex("4881f9ff000000"),                                # cmp rcx, 255
        ("jcc8", 0xE, ".w_s_ok"),                                       # jle
        bytes.fromhex("b9ff000000"),                                    # mov ecx, 255
        ".w_s_ok",
        b"\x4d\x8b\x43" + bytes([left_off]),                            # mov r8, [r11 + left_off]
        bytes.fromhex("4d85c0"),                                        # test r8, r8
        ("jcc8", 0xD, ".w_l_pos"),                                      # jge
        bytes.fromhex("4531c0"),                                        # xor r8d, r8d
        ".w_l_pos",
        bytes.fromhex("4981f8ff000000"),                                # cmp r8, 255
        ("jcc8", 0xE, ".w_l_ok"),                                       # jle
        bytes.fromhex("41b8ff000000"),                                  # mov r8d, 255
        ".w_l_ok",
        bytes.fromhex("48c1e122"),                                      # shl rcx, 34
        bytes.fromhex("4809ca"),                                        # or rdx, rcx
        bytes.fromhex("49c1e02a"),                                      # shl r8, 42
        bytes.fromhex("4c09c2"),                                        # or rdx, r8
        bytes.fromhex("4d63d2"),                                        # movsxd r10, r10d
        bytes.fromhex("49c1e232"),                                      # shl r10, 50
        bytes.fromhex("4c09d2"),                                        # or rdx, r10
        ("rip_mem", b"\x48\x89\x15", g_val_va),                         # mov qword ptr [rip -> g_val], rdx
        bytes.fromhex("41ffe1"),                                        # jmp r9

        # --- Entry 7: BuildStatusLineData tail hook ---
        ".bsl_hook",
        bytes.fromhex("4889c8"),                                        # mov rax, rcx (*StatusLineData)
        bytes.fromhex("4885c0"),                                        # test rax, rax
        ("jcc8", 0x4, ".bsl_ret"),                                      # je .bsl_ret
        b"\x48\x8b\x70" + bytes([session_id_off]),                      # mov rsi, [rax + sid_off]
        b"\x48\x8b\x78" + bytes([session_id_off + 8]),                  # mov rdi, [rax + sid_off + 8]
        bytes.fromhex("4885ff"),                                        # test rdi, rdi
        ("jcc8", 0x4, ".bsl_ret"),                                      # je .bsl_ret
        bytes.fromhex("b9c59d1c81"),                                    # mov ecx, 0x811c9dc5
        ".bsl_hash",
        bytes.fromhex("0fb61648ffc6"),                                  # movzx edx, byte ptr [rsi]; inc rsi
        bytes.fromhex("31d1"),                                          # xor ecx, edx
        bytes.fromhex("69c993010001"),                                  # imul ecx, ecx, 0x01000193
        bytes.fromhex("48ffcf"),                                        # dec rdi
        ("jcc8", 0x5, ".bsl_hash"),                                     # jne .bsl_hash
        bytes.fromhex("85c97502ffc1"),                                  # test ecx, ecx; jne +2; inc ecx
        ("rip_mem", b"\x8b\x15", g_hash_va + 4),                        # mov edx, dword ptr [rip -> g_hash + 4]
        bytes.fromhex("85d2"),                                          # test edx, edx
        ("jcc8", 0x5, ".bsl_check_sid"),                                # jne .bsl_check_sid
        ("rip_mem", b"\x89\x0d", g_hash_va + 4),                        # mov dword ptr [rip -> g_hash + 4], ecx
        ("jmp8", ".bsl_matched"),
        ".bsl_check_sid",
        bytes.fromhex("39ca"),                                          # cmp edx, ecx
        ("jcc8", 0x4, ".bsl_matched"),                                  # je .bsl_matched
        ("rip_mem", b"\x89\x0d", g_hash_va + 4),                        # mov dword ptr [rip -> g_hash + 4], ecx
        bytes.fromhex("31d2"),                                          # xor edx, edx
        ("rip_mem", b"\x89\x15", g_hash_va),                            # mov dword ptr [rip -> g_hash], edx
        ("rip_mem", b"\x48\x89\x15", g_val_va),                         # mov qword ptr [rip -> g_val], rdx
        ".bsl_ret",
        bytes.fromhex("c9c3"),                                          # leave; ret
        ".bsl_matched",
        ("rip_mem", b"\x48\x8b\x15", g_val_va),                         # mov rdx, qword ptr [rip -> g_val]
        b"\x48\x89\x90" + struct.pack("<I", keepalive_field_off),       # mov [rax + keepalive_field_off], rdx
        bytes.fromhex("c9c3"),                                          # leave; ret

        # --- Entry 8: keepAlivePings decimal parser tail ---
        ".kp_parse",
        bytes.fromhex("4885db"),                                        # test rbx, rbx
        ("jcc8", 0x4, ".kp_def"),                                       # je .kp_def
        bytes.fromhex("31c931d2"),                                      # xor ecx, ecx; xor edx, edx
        ".kp_loop",
        bytes.fromhex("0fb63410"),                                      # movzx esi, byte ptr [rax+rdx]
        bytes.fromhex("83ee30"),                                        # sub esi, '0'
        bytes.fromhex("83fe0a"),                                        # cmp esi, 10
        ("jcc8", 0x3, ".kp_def"),                                       # jae .kp_def
        bytes.fromhex("486bc90a"),                                      # imul rcx, rcx, 10
        bytes.fromhex("4801f1"),                                        # add rcx, rsi
        bytes.fromhex("48ffc2"),                                        # inc rdx
        bytes.fromhex("4839da"),                                        # cmp rdx, rbx
        ("jcc8", 0x2, ".kp_loop"),                                      # jb .kp_loop
        bytes.fromhex("4889c8"),                                        # mov rax, rcx
        bytes.fromhex("c9c3"),                                          # leave; ret
        ".kp_def",
        bytes.fromhex("b804000000"),                                    # mov eax, 4
        bytes.fromhex("c9c3"),                                          # leave; ret
    ]

    lbl_offs: dict[str, int] = {}
    pos = 0
    for item in ops:
        if isinstance(item, str):
            lbl_offs[item] = pos
        elif isinstance(item, (bytes, bytearray)):
            pos += len(item)
        elif item[0] in ("jmp8", "jcc8"):
            pos += 2
        elif item[0] == "jmp32":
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

    # Hook ccpaGenerate (nil FP, stop-on-close guard, split-claude guard) & startRequest model guard.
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

    sc_va = code_va + lbl_offs[".stop_close_guard"]
    sc_patched = encode_jmp_rel32(pe.off_to_va(sc_hook_off), sc_va) + nops(sc_span - 5)
    sites.append(
        PatchSite(
            "cache-keepalive",
            "modelapiccpa.(*Client).Generate -> skip claude-keepalive-stop-on-close when FeatureProvider is nil",
            pe.off_to_va(sc_hook_off),
            sc_hook_off,
            None if bytes(data[sc_hook_off : sc_hook_off + sc_span]) == sc_patched else bytes(data[sc_hook_off : sc_hook_off + sc_span]),
            sc_patched,
        )
    )

    sp_va = code_va + lbl_offs[".split_guard"]
    sp_patched = encode_jmp_rel32(pe.off_to_va(sp_hook_off), sp_va) + nops(sp_span - 5)
    sites.append(
        PatchSite(
            "cache-keepalive",
            "modelapiccpa.(*Client).Generate -> skip split-claude-system-prompt when FeatureProvider is nil",
            pe.off_to_va(sp_hook_off),
            sp_hook_off,
            None if bytes(data[sp_hook_off : sp_hook_off + sp_span]) == sp_patched else bytes(data[sp_hook_off : sp_hook_off + sp_span]),
            sp_patched,
        )
    )

    mg_va = code_va + lbl_offs[".model_guard"]
    mg_patched = encode_jmp_rel32(pe.off_to_va(mg_hook_off), mg_va) + nops(3)
    sites.append(
        PatchSite(
            "cache-keepalive",
            "modelapiccpa.(*KeepAliveSession).startRequest -> jump to custom-gateway placeholder model guard",
            pe.off_to_va(mg_hook_off),
            mg_hook_off,
            mg_orig_load,
            mg_patched,
        )
    )

    # Rebuild keepAlivePings body calling `os.Getenv("AGY_CACHE_MAX_TOUCHES")` at the exact stock call PC.
    getenv_va = pe.off_to_va(funcs["osGetenv"][0])
    pre_call_va = pe.off_to_va(kp_body_start)
    pre_call_room = kp_env_call_off - kp_body_start
    setup_core = _assemble_x64(
        pre_call_va,
        [
            ("lea64", (0x48, 0x05), env_va),
            b"\xbb" + struct.pack("<I", len(b"AGY_CACHE_MAX_TOUCHES")),
            bytes.fromhex("31c948894c242848894c2430"),
        ],
    )
    if len(setup_core) > pre_call_room:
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

    # Hook scheduleNextPingLocked, ping's 4 exits, stopLocked, StatusLineData StructField, and BuildStatusLineData.
    sched_patched = encode_jmp_rel32(pe.off_to_va(sched_hook_off), code_va + lbl_offs[".sched_hook"]) + NOP
    sites.append(
        PatchSite(
            "cache-keepalive",
            "modelapiccpa.(*KeepAliveSession).scheduleNextPingLocked -> publish live telemetry",
            pe.off_to_va(sched_hook_off),
            sched_hook_off,
            sched_orig,
            sched_patched,
        )
    )

    fail_idx = 0
    for idx, (h_off, orig_5, state) in enumerate(ping_hooks):
        if state == 2:
            tag = "exhausted"
        else:
            fail_idx += 1
            tag = f"failed #{fail_idx}"
        p_patched = encode_jmp_rel32(pe.off_to_va(h_off), code_va + lbl_offs[f".ping_{idx}"])
        sites.append(
            PatchSite(
                "cache-keepalive",
                f"modelapiccpa.(*KeepAliveSession).ping -> publish {tag} telemetry",
                pe.off_to_va(h_off),
                h_off,
                orig_5,
                p_patched,
            )
        )

    stop_patched = encode_jmp_rel32(pe.off_to_va(stop_hook_off), code_va + lbl_offs[".stop_hook"]) + nops(2)
    sites.append(
        PatchSite(
            "cache-keepalive",
            "modelapiccpa.(*KeepAliveSession).stopLocked -> clear keepalive telemetry",
            pe.off_to_va(stop_hook_off),
            stop_hook_off,
            stop_orig_7,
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
    """Tighten `KeepAliveSession.scheduleNextPingLocked` idle touch interval from 270s (4m30s) to 210s (3m30s)."""
    sched_start, sched_end = funcs["keepAliveSessionScheduleNextPingLocked"]
    stock_ins = b"\x48\xbf" + struct.pack("<Q", KEEPALIVE_STOCK_INTERVAL_NS)
    patched_ins = b"\x48\xbf" + struct.pack("<Q", KEEPALIVE_TUNED_INTERVAL_NS)

    stock_hits = find_all(data, stock_ins, (sched_start, sched_end))
    patched_hits = find_all(data, patched_ins, (sched_start, sched_end))
    if len(stock_hits) + len(patched_hits) != 1:
        raise RuntimeError(
            f"KeepAliveSession.scheduleNextPingLocked: expected 1 270s/210s interval movabs, "
            f"found stock={len(stock_hits)} patched={len(patched_hits)}"
        )
    off = stock_hits[0] if stock_hits else patched_hits[0]
    if 0xE8 not in data[off + 10 : min(sched_end, off + 18)]:
        raise RuntimeError(f"KeepAliveSession.scheduleNextPingLocked: expected time.Time.Add call after interval load at {hex(off)}")

    return (
        PatchSite(
            "keepalive-interval",
            "modelapiccpa.(*KeepAliveSession).scheduleNextPingLocked -> tighten keepalive interval 270s -> 210s",
            pe.off_to_va(off),
            off,
            stock_ins,
            patched_ins,
        ),
    )
