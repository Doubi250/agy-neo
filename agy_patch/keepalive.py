"""Native `modelapiccpa.(*keepAlives)` prompt-cache keepalive & 52-bit telemetry resolver."""

from __future__ import annotations

import struct

from .asm import (
    NOP,
    VM_BASE,
    PatchSite,
    _adrp_add_at,
    _calls_to,
    _find_all,
    _go_struct_type,
    _go_types_base,
    _noptrbss_bounds,
    _section_file_bounds,
    _sp_slot,
    branch_target,
    encode_adrp,
    encode_adrp_add,
    encode_b,
    encode_b_cond,
    encode_b_ne,
    encode_bl,
    go_type_descriptor,
)


def _resolve_keepalive_sites(
    data: bytes | bytearray, funcs: dict[str, tuple[int, int]]
) -> tuple[PatchSite, ...]:
    """Unify OAuth and local gateway onto native `modelapiccpa.(*keepAlives)` and export telemetry to StatusLineData."""
    word = lambda o: struct.unpack_from("<I", data, o)[0]
    pack = lambda *ws: struct.pack(f"<{len(ws)}I", *ws)
    movz = lambda rd, imm, sh=0: 0xD2800000 | ((sh // 16) << 21) | ((imm & 0xFFFF) << 5) | rd
    movk = lambda rd, imm, sh: 0xF2800000 | ((sh // 16) << 21) | ((imm & 0xFFFF) << 5) | rd
    stock_or_none = lambda off, patched: None if bytes(data[off : off + len(patched)]) == patched else bytes(data[off : off + len(patched)])
    ret_bytes = bytes.fromhex("c0035fd6")
    sites: list[PatchSite] = []

    # 1. Gateway session affinity: preserve GenerateContentRequest.SessionId on gateway requests.
    set_role_off = funcs["setToolResultRoleToUser"][0]
    gw_targets = (
        (("buildGatewayHTTPRequest", "codeassistclient.(*CodeAssistClient).buildGatewayHTTPRequest"),)
        if "buildGatewayHTTPRequest" in funcs
        else (
            ("StreamGenerateContentFromGateway", "codeassistclient.(*CodeAssistClient).StreamGenerateContentFromGateway"),
            ("GenerateContentFromGateway", "codeassistclient.(*CodeAssistClient).GenerateContentFromGateway"),
        )
    )
    for sym_key, label in gw_targets:
        calls = _calls_to(data, funcs[sym_key], set_role_off)
        if len(calls) != 1:
            raise RuntimeError(f"{label}: expected 1 call to setToolResultRoleToUser, found {len(calls)}")
        cbz_off = calls[0] + 8
        w_cbz = word(cbz_off)
        target = branch_target(w_cbz, cbz_off)
        if target is None or not (0x0C <= target - cbz_off <= 0x40):
            raise RuntimeError(f"{label}: expected short cbz/b guard after setToolResultRoleToUser at {hex(VM_BASE + cbz_off)}")
        orig_cbz = pack(0xB4000000 | ((((target - cbz_off) // 4) & 0x7FFFF) << 5))
        patched_b = encode_b(VM_BASE + cbz_off, VM_BASE + target)
        if bytes(data[cbz_off : cbz_off + 4]) not in (orig_cbz, patched_b):
            raise RuntimeError(f"{label}: unexpected guard word {hex(w_cbz)} at {hex(VM_BASE + cbz_off)}")
        sites.append(
            PatchSite(
                "cache-keepalive",
                f"{label} -> preserve GenerateContentRequest.SessionId on gateway requests",
                VM_BASE + cbz_off,
                cbz_off,
                orig_cbz,
                patched_b,
            )
        )

    # 2. Route nil FeatureProvider (and nil featureProviderResolver on v1.5.13) through modelapiccpa.keepAlivePings.
    gen_bounds = funcs["ccpaGenerate"]
    kp_bounds = funcs["keepAlivePings"]
    kp_calls = _calls_to(data, gen_bounds, kp_bounds[0])
    if len(kp_calls) != 1:
        raise RuntimeError(f"modelapiccpa.(*Client).Generate: expected 1 call to keepAlivePings, found {len(kp_calls)}")
    kp_call = kp_calls[0]
    ldr_fp_itab = _sp_slot(word(kp_call - 8), 0xF94003E0)
    ldr_fp_data = _sp_slot(word(kp_call - 4), 0xF94003E0)
    w_post1, w_post2 = word(kp_call + 4), word(kp_call + 8)
    v28_split_claude = False
    nil_fp_tramp_spec: dict[str, int] | None = None
    split_guard_info: tuple[int, bytes] | None = None
    if (w_post1 & 0xFFC003FF) == 0x394003E1:
        w_credits = w_post1
    elif w_post1 == 0xAA0003E1 and (w_post2 & 0xFFC003FF) == 0x394003E0:
        w_credits = w_post2
    elif (
        ldr_fp_itab is not None
        and ldr_fp_itab[0] == 0
        and ldr_fp_data is not None
        and ldr_fp_data[0] == 1
        and (str_pings := _sp_slot(w_post1, 0xF90003E0)) is not None
        and str_pings[0] == 0
    ):
        # v1.5.28+: Generate checks fp.GetBool("split-claude-system-prompt") after keepAlivePings and spills
        # pings to [sp, #pings_sp]. Guard the split-claude check with `cbz x3` (keeping `blr x3` at stock PC)
        # and route nil FeatureProvider through a leaf trampoline in trimLastBlock that zeroes all live slots.
        v28_split_claude = True
        fp_itab_sp = ldr_fp_itab[1]
        fp_data_sp = ldr_fp_data[1]
        pings_sp = str_pings[1]
        ldr_pings_x1 = 0xF94003E1 | ((pings_sp // 8) << 10)
        done_hits = [
            o
            for o in range(kp_call + 0x28, min(gen_bounds[1] - 4, kp_call + 0x58), 4)
            if (word(o) & 0xFFC003FF) == 0x394003E0 and word(o + 4) == ldr_pings_x1
        ]
        if len(done_hits) != 1 or word(kp_call + 0x24) != 0xD63F0060:
            raise RuntimeError("modelapiccpa.(*Client).Generate: unexpected split-claude block after keepAlivePings")
        split_done_off = done_hits[0]
        w_credits = word(split_done_off)
        ldr_itab_x3 = 0xF94003E3 | ((fp_itab_sp // 8) << 10)
        ldr_itab_x2 = 0xF94003E2 | ((fp_itab_sp // 8) << 10)
        if w_post2 == ldr_itab_x3:
            getbool_off = ((word(kp_call + 0x10) >> 10) & 0xFFF) * 8
            split_str_va = _adrp_add_at(data, kp_call + 0x18, 1)
        elif (
            w_post2 == ldr_itab_x2
            and (word(kp_call + 0x0C) & 0xFFC003FF) == 0xF9400042
            and word(kp_call + 0x10) == (0xF94003E0 | ((fp_data_sp // 8) << 10))
            and word(kp_call + 0x1C) == 0xAA0203E3
        ):
            getbool_off = ((word(kp_call + 0x0C) >> 10) & 0xFFF) * 8
            split_str_va = _adrp_add_at(data, kp_call + 0x14, 1)
        else:
            raise RuntimeError("modelapiccpa.(*Client).Generate: unexpected instructions before split-claude blr x3")
        split_flag = b"split-claude-system-prompt"
        if (
            split_str_va is None
            or not (0 <= split_str_va - VM_BASE <= len(data) - len(split_flag))
            or bytes(data[split_str_va - VM_BASE : split_str_va - VM_BASE + len(split_flag)]) != split_flag
            or word(kp_call + 0x20) != (0xD2800002 | (len(split_flag) << 5))
        ):
            raise RuntimeError("modelapiccpa.(*Client).Generate: split-claude-system-prompt string mismatch")
        split_guard_off = kp_call + 8
        split_guard_code = (
            pack(
                ldr_itab_x3,
                0xB4000003 | ((((split_done_off - (kp_call + 12)) // 4) & 0x7FFFF) << 5),
                0xF9400063 | ((getbool_off // 8) << 10),
                0xF94003E0 | ((fp_data_sp // 8) << 10),
            )
            + encode_adrp_add(VM_BASE + kp_call + 0x18, split_str_va, 1)
            + pack(word(kp_call + 0x20))
        )
        split_guard_info = (split_guard_off, split_guard_code)
    else:
        w_credits = 0
    if ldr_fp_data is None or ldr_fp_data[0] != 1 or not w_credits:
        raise RuntimeError("modelapiccpa.(*Client).Generate: unexpected stack loads around keepAlivePings call")
    fp_data_sp = ldr_fp_data[1]
    credits_sp = (w_credits >> 10) & 0xFFF

    cbnz_guards = [
        o
        for o in range(gen_bounds[0], kp_call - 12, 4)
        if (word(o) & 0xFF000000) == 0xB5000000 and branch_target(word(o), o) == o + 0x10
    ]
    if len(cbnz_guards) not in (1, 2):
        raise RuntimeError(f"modelapiccpa.(*Client).Generate: expected 1 or 2 cbnz feature-provider guards, found {len(cbnz_guards)}")
    g2_body = cbnz_guards[-1] + 4
    if v28_split_claude:
        nil_fp_tramp_spec = {
            "g2_body": g2_body,
            "g1_body": cbnz_guards[0] + 4 if len(cbnz_guards) == 2 else -1,
            "fp_itab_sp": fp_itab_sp,
            "fp_data_sp": fp_data_sp,
            "credits_sp": credits_sp,
            "kp_call": kp_call,
        }
        assert split_guard_info is not None
        sites.append(
            PatchSite(
                "cache-keepalive",
                "modelapiccpa.(*Client).Generate -> skip split-claude-system-prompt when FeatureProvider is nil",
                VM_BASE + split_guard_info[0],
                split_guard_info[0],
                stock_or_none(split_guard_info[0], split_guard_info[1]),
                split_guard_info[1],
            )
        )
    else:
        g2_patched = (
            pack(
                0xF90003FF | ((fp_data_sp // 8) << 10),
                0x390003FF | (credits_sp << 10),
            )
            + encode_b(VM_BASE + g2_body + 8, VM_BASE + kp_call)
        )
        if len(cbnz_guards) == 2:
            g1_body = cbnz_guards[0] + 4
            g1_patched = pack(0xAA1F03E0, 0xAA1F03E1) + encode_b(VM_BASE + g1_body + 8, VM_BASE + g2_body)
            sites.append(
                PatchSite(
                    "cache-keepalive",
                    "modelapiccpa.(*Client).Generate -> route nil featureProviderResolver through keepAlivePings",
                    VM_BASE + g1_body,
                    g1_body,
                    stock_or_none(g1_body, g1_patched),
                    g1_patched,
                )
            )
        sites.append(
            PatchSite(
                "cache-keepalive",
                "modelapiccpa.(*Client).Generate -> route nil FeatureProvider through keepAlivePings",
                VM_BASE + g2_body,
                g2_body,
                stock_or_none(g2_body, g2_patched),
                g2_patched,
            )
        )

    # 3a. Skip keepalive registration for all subagents (`parent_cascade_id != ""`).
    br_bounds = funcs["keepAlivesBeforeRequest"]
    v28_keepalive = "keepAliveTrajectoryID" in funcs
    sub_bounds = funcs["keepAliveTrajectoryID"] if v28_keepalive else br_bounds
    sub_label = "modelapiccpa.keepAliveTrajectoryID" if v28_keepalive else "modelapiccpa.(*keepAlives).beforeRequest"
    sub_guards = [
        (o + 4, branch_target(word(t), t), main_flow)
        for o in range(sub_bounds[0], min(sub_bounds[1], sub_bounds[0] + 0x160), 4)
        if (word(o) & 0xFF00001F) == 0xB4000004
        and (main_flow := branch_target(word(o), o)) is not None
        and 0x100 <= main_flow - o <= 0x280
        for t in (main_flow - 4,)
        if (word(t) & 0xFFF8001F) == 0x37000003
    ]
    if len(sub_guards) != 1 or sub_guards[0][1] is None:
        raise RuntimeError(f"{sub_label}: expected 1 parent_cascade_id guard, found {sub_guards}")
    sub_skip_off, sub_early_ret, sub_dead_end = sub_guards[0]
    sub_skip_patched = encode_b(VM_BASE + sub_skip_off, VM_BASE + sub_early_ret)
    sites.append(
        PatchSite(
            "cache-keepalive",
            f"{sub_label} -> skip keepalive on all subagents (parent_cascade_id set)",
            VM_BASE + sub_skip_off,
            sub_skip_off,
            stock_or_none(sub_skip_off, sub_skip_patched),
            sub_skip_patched,
        )
    )

    # 3a2. Skip keepalive (and cancel any running Gemini timer via stopLocked) for custom gateway
    # placeholder models (e.g. GPT / Devin models), whose upstream prompt caches do not need
    # Gemini's 4m30s maxOutputTokens=1 touch and reject max_output_tokens < 16.
    admin_list_bounds = funcs["buildResponseFromAdminModelList"]
    ph_hits: list[tuple[int, int]] = []
    for o in range(admin_list_bounds[0], admin_list_bounds[1] - 8, 4):
        if word(o) == 0x92401063 and (word(o + 4) & 0xFFC003FF) == 0x91000062:
            ph_base = (word(o + 4) >> 10) & 0xFFF
            ph_count = 32
            ph_hits.append((ph_base, ph_count))
    if len(ph_hits) != 1 or not (0 < ph_hits[0][0] <= 0xFFF):
        raise RuntimeError(f"buildResponseFromAdminModelList: expected 1 placeholder enum range, found {ph_hits}")
    ph_base, ph_count = ph_hits[0]

    v28_model_guard_spec: dict[str, int] | None = None
    if v28_keepalive:
        # v1.5.28+: beforeRequest no longer has a maxPings<=0 early exit (entries stay for manual PingPromptCache),
        # but it has a lock -> stopLocked(trajID) -> unlock -> return(nil,nil) block for RequestType=="checkpoint".
        # Hook the `ldr x3, [sp, #req_sp]` right after keepAliveTrajectoryID to jump to a leaf guard in trimLastBlock
        # that routes maxPings<=0 or placeholder models into that stopLocked exit (preserving x0/x1 = trajID).
        traj_calls = _calls_to(data, br_bounds, funcs["keepAliveTrajectoryID"][0])
        if len(traj_calls) != 1:
            raise RuntimeError(f"keepAlives.beforeRequest: expected 1 keepAliveTrajectoryID call, found {len(traj_calls)}")
        hook_off = traj_calls[0] + 16
        if (word(traj_calls[0] + 4) & 0xFFF8001F) != 0x36000002:
            raise RuntimeError("keepAlives.beforeRequest: expected `tbz w2, #0` after keepAliveTrajectoryID")
        stp_req = [
            ((word(o) >> 15) & 0x7F) * 8
            for o in range(br_bounds[0], min(br_bounds[1], br_bounds[0] + 0x40), 4)
            if (word(o) & 0xFFC07FFF) == 0xA90013E3
        ]
        str_mp = [
            sl[1]
            for o in range(br_bounds[0], min(br_bounds[1], br_bounds[0] + 0x40), 4)
            if (sl := _sp_slot(word(o), 0xF90003E0)) is not None and sl[0] == 5
        ]
        if len(stp_req) != 1 or len(str_mp) != 1 or str_mp[0] != stp_req[0] + 16:
            raise RuntimeError(f"keepAlives.beforeRequest: unexpected prologue spills req={stp_req} maxPings={str_mp}")
        req_sp, stream_req_sp, max_pings_sp = stp_req[0], stp_req[0] + 8, str_mp[0]
        chk_movs = [
            o
            for o in range(hook_off, min(br_bounds[1] - 0x40, hook_off + 0x40), 4)
            if word(o) == 0xD28D0C65  # mov x5, #0x6863 ("ch" of "checkpoint")
        ]
        if len(chk_movs) != 1:
            raise RuntimeError(f"keepAlives.beforeRequest: expected 1 checkpoint tag check, found {len(chk_movs)}")
        chk_bnes = [
            o
            for o in range(chk_movs[0], min(br_bounds[1], chk_movs[0] + 0x30), 4)
            if (word(o) & 0xFF00001F) == 0x54000001  # b.ne
        ]
        if len(chk_bnes) != 2:
            raise RuntimeError(f"keepAlives.beforeRequest: expected 2 checkpoint b.ne branches, found {len(chk_bnes)}")
        stop_entry_off = chk_bnes[-1] + 4
        if not _calls_to(data, (stop_entry_off, min(br_bounds[1], stop_entry_off + 0x90)), funcs["keepAlivesStopLocked"][0]):
            raise RuntimeError("keepAlives.beforeRequest: checkpoint branch no longer calls stopLocked")
        v28_model_guard_spec = {
            "hook_off": hook_off,
            "req_sp": req_sp,
            "stream_req_sp": stream_req_sp,
            "max_pings_sp": max_pings_sp,
            "stop_entry_off": stop_entry_off,
        }
    else:
        guard_cave_off = sub_skip_off + 4
        max_pings_hits = [
            o
            for o in range(br_bounds[0], br_bounds[1] - 12, 4)
            if o != guard_cave_off
            and word(o + 4) == 0xF10000BF
            and (word(o + 8) & 0xFF00001F) == 0x5400000D
            and (
                (word(o) & 0xFFC003FF) == 0xF94003E5
                or branch_target(word(o), o) == guard_cave_off
            )
        ]
        if len(max_pings_hits) != 1:
            raise RuntimeError(f"keepAlives.beforeRequest: expected 1 maxPings<=0 guard, found {len(max_pings_hits)}")
        max_pings_off = max_pings_hits[0]
        stop_locked_off = branch_target(word(max_pings_off + 8), max_pings_off + 8)
        if stop_locked_off is None:
            raise RuntimeError("keepAlives.beforeRequest: failed to decode maxPings<=0 stopLocked branch")
        orig_ldr_max_pings = word(max_pings_off) if (word(max_pings_off) & 0xFFC003FF) == 0xF94003E5 else word(guard_cave_off)
        if (orig_ldr_max_pings & 0xFFC003FF) != 0xF94003E5:
            raise RuntimeError(f"keepAlives.beforeRequest: unexpected maxPings load {hex(orig_ldr_max_pings)}")
        max_pings_sp = ((orig_ldr_max_pings >> 10) & 0xFFF) * 8
        stream_req_sp = max_pings_sp - 8
        # Verify streamReq stack slot matches `stp x3, x4, [sp, #...]` in prologue (`[sp, #stream_req_sp - 8]`).
        stp_x3_x4_imm = ((stream_req_sp - 8) // 8) & 0x7F
        if not any(
            word(o) == (0xA90013E3 | (stp_x3_x4_imm << 15))
            for o in range(br_bounds[0], min(br_bounds[1], br_bounds[0] + 0x80), 4)
        ):
            raise RuntimeError(
                f"keepAlives.beforeRequest: could not verify streamReq slot [sp, #{hex(stream_req_sp)}] from prologue"
            )
        resume_off = max_pings_off + 12
        guard_cave_va = VM_BASE + guard_cave_off
        guard_cave_code = (
            pack(
                orig_ldr_max_pings,
                0xF10000BF,
            )
            + encode_b_cond(guard_cave_va + 8, VM_BASE + stop_locked_off, 0xD)
            + pack(
                0xF94003E6 | ((stream_req_sp // 8) << 10),
                0xB4000006 | ((((resume_off - (guard_cave_off + 16)) // 4) & 0x7FFFF) << 5),
                0xB94000C6,
                0x510000C6 | (ph_base << 10),
                0x710000DF | (ph_count << 10),
            )
            + encode_b_cond(guard_cave_va + 32, VM_BASE + stop_locked_off, 0x3)
            + encode_b(guard_cave_va + 36, VM_BASE + resume_off)
        )
        if guard_cave_off + len(guard_cave_code) > sub_dead_end:
            raise RuntimeError("keepAlives.beforeRequest: dead subagent_type block too small for model guard")
        sites.append(
            PatchSite(
                "cache-keepalive",
                "modelapiccpa.(*keepAlives).beforeRequest -> jump to custom-gateway model keepalive guard",
                VM_BASE + max_pings_off,
                max_pings_off,
                pack(orig_ldr_max_pings),
                encode_b(VM_BASE + max_pings_off, guard_cave_va),
            )
        )
        sites.append(
            PatchSite(
                "cache-keepalive",
                "modelapiccpa.(*keepAlives).beforeRequest -> skip keepalive on custom gateway placeholder models",
                guard_cave_va,
                guard_cave_off,
                stock_or_none(guard_cave_off, guard_cave_code),
                guard_cave_code,
            )
        )

    # 3b. Preserve full prompt prefix by NOPing `bl trimLastBlock`.
    tlb_start, tlb_end = funcs["trimLastBlock"]
    tlb_caller_bounds = funcs["buildPingRequest"] if "buildPingRequest" in funcs else br_bounds
    tlb_caller_label = "modelapiccpa.buildPingRequest" if "buildPingRequest" in funcs else "modelapiccpa.(*keepAlives).beforeRequest"
    tlb_sites = [
        o + 4
        for o in range(tlb_caller_bounds[0], tlb_caller_bounds[1] - 8, 4)
        if word(o) in (0xAA0103E0, 0xF9001004)
        and (branch_target(word(o + 4), o + 4) == tlb_start or bytes(data[o + 4 : o + 8]) == NOP)
        and (_sp_slot(word(o + 8), 0xF94003E0) or (None, None))[0] == 1
    ]
    if len(tlb_sites) != 1:
        raise RuntimeError(f"{tlb_caller_label}: expected 1 trimLastBlock call site, found {len(tlb_sites)}")
    tlb_call = tlb_sites[0]
    sites.append(
        PatchSite(
            "cache-keepalive",
            f"{tlb_caller_label} -> skip trimLastBlock to preserve full prompt prefix",
            VM_BASE + tlb_call,
            tlb_call,
            encode_bl(VM_BASE + tlb_call, VM_BASE + tlb_start),
            NOP,
        )
    )

    # 4. Reserve two contiguous unused Halloween __noptrbss uint64 globals (`g_hash`, `g_val`).
    noptr_lo, noptr_hi = _noptrbss_bounds(data)
    hi_start, hi_end = funcs["halloweenInit"]
    hw_slots: list[tuple[int, int, int]] = []
    for o in range(hi_start, hi_end - 12, 4):
        bt = branch_target(word(o), o)
        if (bt is not None and (word(o) >> 26) == 0x25) or word(o) == 0xAA1F03E0:
            w_adrp, w_str = word(o + 4), word(o + 8)
            if (w_adrp & 0x9F00001F) == 0x9000001B and (w_str & 0xFFC003FF) == 0xF9000360:
                immlo = (w_adrp >> 29) & 0x3
                immhi = (w_adrp >> 5) & 0x7FFFF
                imm = (immhi << 2) | immlo
                if imm & (1 << 20):
                    imm -= 1 << 21
                page = ((VM_BASE + o + 4) & ~0xFFF) + (imm << 12)
                gva = page + (((w_str >> 10) & 0xFFF) * 8)
                if noptr_lo <= gva < noptr_hi:
                    hw_slots.append((o, bt if bt is not None else funcs["lipglossColor"][0], gva))
    if len(hw_slots) != 2 or hw_slots[1][2] != hw_slots[0][2] + 8:
        raise RuntimeError(f"halloween.init: expected 2 adjacent __noptrbss uint64 stores, found {hw_slots}")
    g_hash_va, g_val_va = hw_slots[0][2], hw_slots[1][2]
    for idx, (bl_off, bl_tgt, _) in enumerate(hw_slots):
        role = "session hash" if idx == 0 else "packed telemetry"
        sites.append(
            PatchSite(
                "cache-keepalive",
                f"halloween.init -> reserve __noptrbss uint64 ({role})",
                VM_BASE + bl_off,
                bl_off,
                encode_bl(VM_BASE + bl_off, VM_BASE + bl_tgt),
                pack(0xAA1F03E0),
            )
        )

    # 5. Go reflection metadata for `modelapiccpa.keepAlive` and `types.StatusLineData`.
    types_base = _go_types_base(data, funcs)
    _, _, _, ka_fields = _go_struct_type(data, "*modelapiccpa.keepAlive", types_base)
    ka_map = {nm: byte_off for _, nm, _, _, byte_off in ka_fields}
    for req_nm in ("refreshedAt", "pingsSent", "pingsLeft"):
        if req_nm not in ka_map:
            raise RuntimeError(f"modelapiccpa.keepAlive missing field {req_nm!r}: {list(ka_map)}")
    ref_off, sent_off, left_off = ka_map["refreshedAt"], ka_map["pingsSent"], ka_map["pingsLeft"]
    if ref_off % 8 or sent_off % 8 or left_off % 8:
        raise RuntimeError(f"modelapiccpa.keepAlive unaligned offsets: {ka_map}")

    _, sl_size, sl_ptrb, sl_fields = _go_struct_type(data, "*types.StatusLineData", types_base)
    sl_by_name = {nm: (slot_off, fn_va, ft_va, byte_off) for slot_off, nm, fn_va, ft_va, byte_off in sl_fields}
    if "SessionID" not in sl_by_name or "TerminalWidth" not in sl_by_name:
        raise RuntimeError("types.StatusLineData missing SessionID or TerminalWidth")
    session_id_off = sl_by_name["SessionID"][3]
    int_type_va = sl_by_name["TerminalWidth"][2]
    last_slot_off, last_nm, _, _, keepalive_field_off = sl_fields[-1]
    if last_nm not in ("statusLineDataInternal", "CacheKeepalive") or keepalive_field_off < sl_ptrb or keepalive_field_off + 8 > sl_size:
        raise RuntimeError(
            f"types.StatusLineData trailing slot unusable: field={last_nm!r} off={hex(keepalive_field_off)} "
            f"ptrbytes={hex(sl_ptrb)} size={hex(sl_size)}"
        )
    orig_internal_type_va = VM_BASE + go_type_descriptor(data, "*types.statusLineDataInternal", types_base)
    go_type = _section_file_bounds(data, "__DATA_CONST", "__go_type")
    internal_nm = b"statusLineDataInternal"
    internal_recs = [
        VM_BASE + i - 2
        for i in _find_all(data, internal_nm, go_type)
        if data[i - 1] == len(internal_nm) and data[i - 2] == 0x08
    ]
    if len(internal_recs) != 1:
        raise RuntimeError(f"Expected 1 abi.Name for statusLineDataInternal, found {len(internal_recs)}")
    orig_internal_name_va = internal_recs[0]

    # 6. Assemble cave contents inside trimLastBlock.
    cave_va = VM_BASE + tlb_start
    kp_start, kp_end = kp_bounds
    if kp_end - kp_start < 0x88 or word(kp_start + 0x0C) != 0xF81D0FFE or word(kp_start + 0x74) != 0xD65F03C0:
        raise RuntimeError("modelapiccpa.keepAlivePings frame layout changed")
    kp_call_pc = kp_start + 0x38
    if word(kp_call_pc) != 0xD63F0060 and branch_target(word(kp_call_pc), kp_call_pc) != funcs["osGetenv"][0]:
        raise RuntimeError("modelapiccpa.keepAlivePings: expected call at +0x38")
    kp_set_x0_va = VM_BASE + kp_start + 0x68

    parse_tail_va = cave_va
    parse_tail_code = (
        pack(
            0x39400403,
            0x7100C063,
            0x7100247F,
            0x54000068,
            movz(4, 10),
            0x9B040C42,
        )
        + encode_b(parse_tail_va + 24, kp_set_x0_va)
    )

    entry_live_va = parse_tail_va + len(parse_tail_code)
    entry_exhausted_va = entry_live_va + 8
    entry_failed_va = entry_exhausted_va + 8
    entry_clear_va = entry_failed_va + 8
    writer_common_va = entry_clear_va + 8

    stubs_code = (
        pack(movz(8, 1)) + encode_b(entry_live_va + 4, writer_common_va)
        + pack(movz(8, 2)) + encode_b(entry_exhausted_va + 4, writer_common_va)
        + pack(movz(8, 3)) + encode_b(entry_failed_va + 4, writer_common_va)
        + pack(0xAA1F03E8) + encode_b(entry_clear_va + 4, writer_common_va)
    )

    wall_to_int = 0xDD7B17F80
    unix_to_int = 0xE7791F700
    traj_h_ldr = 0xB94000C7 | (((g_hash_va & 0xFFF) // 4) << 10)
    traj_h_str = 0xB90000C3 | (((g_hash_va & 0xFFF) // 4) << 10)
    traj_h_clr = 0xB90000DF | (((g_hash_va & 0xFFF) // 4) << 10)
    sid_h_ldr = 0xB94000C7 | ((((g_hash_va + 4) & 0xFFF) // 4) << 10)
    sid_h_str = 0xB90000C3 | ((((g_hash_va + 4) & 0xFFF) // 4) << 10)
    g_val_str0 = 0xF900013F | (((g_val_va & 0xFFF) // 8) << 10)
    g_val_str2 = 0xF9000122 | (((g_val_va & 0xFFF) // 8) << 10)

    def assemble_block(base_va: int, spec: list) -> bytes:
        labels: dict[str, int] = {}
        idx = 0
        for item in spec:
            if isinstance(item, str):
                labels[item] = idx
            else:
                idx += 1
        out_words: list[int] = []
        pc_idx = 0
        for item in spec:
            if isinstance(item, str):
                continue
            if callable(item):
                item = item(base_va + pc_idx * 4, {k: base_va + v * 4 for k, v in labels.items()})
            out_words.append(item if isinstance(item, int) else struct.unpack("<I", item)[0])
            pc_idx += 1
        return pack(*out_words)

    cbz_x = lambda rt, tgt: lambda pc, L: 0xB4000000 | ((((L[tgt] - pc) // 4) & 0x7FFFF) << 5) | rt
    cbnz_x = lambda rt, tgt: lambda pc, L: 0xB5000000 | ((((L[tgt] - pc) // 4) & 0x7FFFF) << 5) | rt
    b_cond = lambda cond, tgt: lambda pc, L: encode_b_cond(pc, L[tgt], cond)
    adrp_op = lambda rd, target_va: lambda pc, L: encode_adrp(pc, target_va, rd)
    tbz_bit63 = lambda rt, tgt: lambda pc, L: 0xB6F80000 | ((((L[tgt] - pc) // 4) & 0x3FFF) << 5) | rt
    cbnz_w = lambda rt, tgt: lambda pc, L: 0x35000000 | ((((L[tgt] - pc) // 4) & 0x7FFFF) << 5) | rt

    writer_spec: list = [
        0xA9410BE1,
        cbz_x(2, "ret"),
        movz(3, 0x9DC5),
        movk(3, 0x811C, 16),
        movz(4, 0x0193),
        movk(4, 0x0100, 16),
        "hash_loop",
        0x38401425,
        0x4A050063,
        0x1B047C63,
        0xF1000442,
        b_cond(0x1, "hash_loop"),
        0x7100007F,
        0x1A9F1463,
        adrp_op(6, g_hash_va),
        adrp_op(9, g_val_va),
        cbnz_x(8, "non_clear"),
        traj_h_ldr,
        0x6B0300FF,
        b_cond(0x1, "ret"),
        g_val_str0,
        0xD65F03C0,
        "non_clear",
        0xF94013E1,
        cbz_x(1, "ret"),
        0xF9400025 | ((sent_off // 8) << 10),
        cbnz_x(5, "verify_traj"),
        traj_h_str,
        0x2A0303E7,
        b_cond(0xE, "pack_entry"),
        "verify_traj",
        traj_h_ldr,
        0x6B0300FF,
        b_cond(0x1, "ret"),
        "pack_entry",
        0xA9400C22 | (((ref_off // 8) & 0x3F) << 15),
        tbz_bit63(2, "no_mono"),
        0xD35EF844,
        movz(5, wall_to_int & 0xFFFF),
        movk(5, (wall_to_int >> 16) & 0xFFFF, 16),
        movk(5, (wall_to_int >> 32) & 0xFFFF, 32),
        0x8B050083,
        "no_mono",
        movz(5, unix_to_int & 0xFFFF),
        movk(5, (unix_to_int >> 16) & 0xFFFF, 16),
        movk(5, (unix_to_int >> 32) & 0xFFFF, 32),
        0xEB050062,
        0x9A9FC042,
        0xD3408442,
        0xF9400023 | ((sent_off // 8) << 10),
        0xF100007F,
        0x9A9FC063,
        movz(5, 255),
        0xF103FC7F,
        0x9A859063,
        0xF9400024 | ((left_off // 8) << 10),
        0xF100009F,
        0x9A9FC084,
        0xF103FC9F,
        0x9A859084,
        0xAA038842,
        0xAA04A842,
        0xAA08C842,
        g_val_str2,
        "ret",
        0xD65F03C0,
    ]
    writer_code = assemble_block(writer_common_va, writer_spec)

    sl_read_va = writer_common_va + len(writer_code)
    g_val_ldr8 = 0xF9400128 | (((g_val_va & 0xFFF) // 8) << 10)
    sl_store_ka = 0xF9000008 | ((keepalive_field_off // 8) << 10)
    sl_load_sid = 0xA9400801 | (((session_id_off // 8) & 0x3F) << 15)

    sl_spec: list = [
        cbz_x(0, "ret"),
        sl_load_sid,
        cbz_x(2, "ret"),
        movz(3, 0x9DC5),
        movk(3, 0x811C, 16),
        movz(4, 0x0193),
        movk(4, 0x0100, 16),
        "hash_loop",
        0x38401425,
        0x4A050063,
        0x1B047C63,
        0xF1000442,
        b_cond(0x1, "hash_loop"),
        0x7100007F,
        0x1A9F1463,
        adrp_op(6, g_hash_va),
        adrp_op(9, g_val_va),
        sid_h_ldr,
        cbnz_w(7, "check_sid"),
        sid_h_str,
        b_cond(0xE, "matched"),
        "check_sid",
        0x6B0300FF,
        b_cond(0x0, "matched"),
        sid_h_str,
        traj_h_clr,
        g_val_str0,
        0xD65F03C0,
        "matched",
        g_val_ldr8,
        sl_store_ka,
        "ret",
        0xD65F03C0,
    ]
    sl_code = assemble_block(sl_read_va, sl_spec)

    extra_code = b""
    extra_va = sl_read_va + len(sl_code)
    if nil_fp_tramp_spec is not None:
        nil_fp_va = extra_va
        nil_fp_code = (
            pack(
                0xF90003FF | ((nil_fp_tramp_spec["fp_itab_sp"] // 8) << 10),
                0xF90003FF | ((nil_fp_tramp_spec["fp_data_sp"] // 8) << 10),
                0x390003FF | (nil_fp_tramp_spec["credits_sp"] << 10),
                0xAA1F03E0,
                0xAA1F03E1,
            )
            + encode_b(nil_fp_va + 20, VM_BASE + nil_fp_tramp_spec["kp_call"])
        )
        extra_code += nil_fp_code
        extra_va += len(nil_fp_code)
        g2_b = nil_fp_tramp_spec["g2_body"]
        g2_patched = encode_b(VM_BASE + g2_b, nil_fp_va) + NOP * 2
        if nil_fp_tramp_spec["g1_body"] != -1:
            g1_b = nil_fp_tramp_spec["g1_body"]
            g1_patched = pack(0xAA1F03E0, 0xAA1F03E1) + encode_b(VM_BASE + g1_b + 8, VM_BASE + g2_b)
            sites.append(
                PatchSite(
                    "cache-keepalive",
                    "modelapiccpa.(*Client).Generate -> route nil featureProviderResolver through keepAlivePings",
                    VM_BASE + g1_b,
                    g1_b,
                    stock_or_none(g1_b, g1_patched),
                    g1_patched,
                )
            )
        sites.append(
            PatchSite(
                "cache-keepalive",
                "modelapiccpa.(*Client).Generate -> route nil FeatureProvider through keepAlivePings",
                VM_BASE + g2_b,
                g2_b,
                stock_or_none(g2_b, g2_patched),
                g2_patched,
            )
        )

    if v28_model_guard_spec is not None:
        mg_va = extra_va
        hk_off = v28_model_guard_spec["hook_off"]
        stop_entry_va = VM_BASE + v28_model_guard_spec["stop_entry_off"]
        ldr_req_x3 = 0xF94003E3 | ((v28_model_guard_spec["req_sp"] // 8) << 10)
        mg_spec: list = [
            0xF94003E5 | ((v28_model_guard_spec["max_pings_sp"] // 8) << 10),
            0xF10000BF,
            lambda pc, L: encode_b_cond(pc, stop_entry_va, 0xD),
            0xF94003E6 | ((v28_model_guard_spec["stream_req_sp"] // 8) << 10),
            cbz_x(6, "resume"),
            0xB94000C6,
            0x510000C6 | (ph_base << 10),
            0x710000DF | (ph_count << 10),
            lambda pc, L: encode_b_cond(pc, stop_entry_va, 0x3),
            "resume",
            ldr_req_x3,
            lambda pc, L: encode_b(pc, VM_BASE + hk_off + 4),
        ]
        mg_code = assemble_block(mg_va, mg_spec)
        extra_code += mg_code
        extra_va += len(mg_code)
        mg_hook_patched = encode_b(VM_BASE + hk_off, mg_va)
        if word(hk_off) != ldr_req_x3 and bytes(data[hk_off : hk_off + 4]) != mg_hook_patched:
            raise RuntimeError(f"keepAlives.beforeRequest: unexpected instruction {hex(word(hk_off))} at model guard hook")
        sites.append(
            PatchSite(
                "cache-keepalive",
                "modelapiccpa.(*keepAlives).beforeRequest -> jump to custom-gateway model keepalive guard",
                VM_BASE + hk_off,
                hk_off,
                pack(ldr_req_x3),
                mg_hook_patched,
            )
        )

    env_bytes = b"AGY_CACHE_MAX_TOUCHES"
    env_va = extra_va
    env_padded = env_bytes + b"\x00" * ((4 - len(env_bytes) % 4) % 4)

    field_name = b"CacheKeepalive"
    field_tag = b'json:"cache_keepalive,omitempty"'
    abi_name_va = env_va + len(env_padded)
    abi_name_bytes = bytes([0x03, len(field_name)]) + field_name + bytes([len(field_tag)]) + field_tag
    abi_name_padded = abi_name_bytes + b"\x00" * ((4 - len(abi_name_bytes) % 4) % 4)

    cave_payload = parse_tail_code + stubs_code + writer_code + sl_code + extra_code + env_padded + abi_name_padded
    if len(cave_payload) > tlb_end - tlb_start:
        raise RuntimeError(f"keepalive cave needs {len(cave_payload)}B, trimLastBlock has {tlb_end - tlb_start}B")

    sites.append(
        PatchSite(
            "cache-keepalive",
            "modelapiccpa.trimLastBlock -> keepalive telemetry helpers and CacheKeepalive abi.Name",
            cave_va,
            tlb_start,
            stock_or_none(tlb_start, cave_payload),
            cave_payload,
        )
    )

    # 7. Rebuild keepAlivePings body (+0x18..+0x6c, 84B).
    kp_body_off = kp_start + 0x18
    kp_body_va = VM_BASE + kp_body_off
    kp_body_code = (
        pack(0xA903FFFF)
        + encode_adrp_add(kp_body_va + 0x04, env_va, 0)
        + pack(movz(1, len(env_bytes)))
        + NOP * 4
        + encode_bl(VM_BASE + kp_call_pc, VM_BASE + funcs["osGetenv"][0])
        + pack(
            movz(2, 4),
            0xB4000141,
            0x39400003,
            0xAA1F03E2,
            0x7100C063,
            0x7100247F,
            0x540000A8,
            0x2A0303E2,
            0xF100043F,
        )
        + encode_b_ne(kp_body_va + 0x48, parse_tail_va)
        + NOP
        + pack(0xAA0203E0)
    )
    assert len(kp_body_code) == 0x54
    sites.append(
        PatchSite(
            "cache-keepalive",
            "modelapiccpa.keepAlivePings -> read AGY_CACHE_MAX_TOUCHES (default 4, 0 disables)",
            kp_body_va,
            kp_body_off,
            stock_or_none(kp_body_off, kp_body_code),
            kp_body_code,
        )
    )

    # 8. Tail-hook scheduleNextPingLocked, ping's 4 mapdelete exits, stopLocked, and BuildStatusLineData.
    def find_rets(bounds: tuple[int, int], expected_targets: set[int]) -> list[int]:
        return [
            o
            for o in range(bounds[0], bounds[1], 4)
            if word(o) == 0xD65F03C0
            or ((word(o) >> 26) == 0x05 and branch_target(word(o), o) in expected_targets)
        ]

    cave_entry_offs = {
        entry_live_va - VM_BASE,
        entry_exhausted_va - VM_BASE,
        entry_failed_va - VM_BASE,
        entry_clear_va - VM_BASE,
        sl_read_va - VM_BASE,
    }

    sched_rets = find_rets(funcs["scheduleNextPingLocked"], cave_entry_offs)
    if len(sched_rets) != 1:
        raise RuntimeError(f"scheduleNextPingLocked: expected 1 ret, found {len(sched_rets)}")
    sites.append(
        PatchSite(
            "cache-keepalive",
            "modelapiccpa.(*keepAlives).scheduleNextPingLocked -> publish live keepalive telemetry",
            VM_BASE + sched_rets[0],
            sched_rets[0],
            ret_bytes,
            encode_b(VM_BASE + sched_rets[0], entry_live_va),
        )
    )

    mapdel_off = funcs["mapdeleteFaststr"][0]
    ping_bounds = funcs["keepAlivesPing"]
    stop_bounds = funcs["keepAlivesStopLocked"]
    ping_del_calls = _calls_to(data, ping_bounds, mapdel_off)
    all_ping_rets = find_rets(ping_bounds, cave_entry_offs)
    if len(ping_del_calls) == 4:
        for idx, del_call in enumerate(ping_del_calls):
            ret_off = next((r for r in all_ping_rets if 0 < r - del_call <= 0x60), None)
            if ret_off is None:
                raise RuntimeError(f"keepAlives.ping: no ret within 0x60B after mapdelete at {hex(VM_BASE + del_call)}")
            exhausted = any(
                (word(o) & 0xFFC00000) == 0xF9000000 and (((word(o) >> 10) & 0xFFF) * 8) == left_off
                for o in range(max(ping_bounds[0], del_call - 0x30), del_call, 4)
            )
            target_va = entry_exhausted_va if exhausted else entry_failed_va
            tag = "exhausted" if exhausted else f"failed #{idx + 1}"
            sites.append(
                PatchSite(
                    "cache-keepalive",
                    f"modelapiccpa.(*keepAlives).ping -> publish {tag} keepalive telemetry",
                    VM_BASE + ret_off,
                    ret_off,
                    ret_bytes,
                    encode_b(VM_BASE + ret_off, target_va),
                )
            )
    elif not ping_del_calls and "scheduleAfterStartLocked" in funcs:
        # v1.5.28+: ping delegates the 3 failed/stale exits to stopLocked and the exhausted exit
        # (pingsLeft <= 0) to scheduleAfterStartLocked (which schedules 15m idle expiry).
        stop_calls = _calls_to(data, ping_bounds, stop_bounds[0])
        exhaust_calls = _calls_to(data, ping_bounds, funcs["scheduleAfterStartLocked"][0])
        if len(stop_calls) != 3 or len(exhaust_calls) != 1:
            raise RuntimeError(
                f"keepAlives.ping: expected 3 stopLocked + 1 scheduleAfterStartLocked calls, found {len(stop_calls)} + {len(exhaust_calls)}"
            )
        if not any(
            (word(o) & 0xFFC00000) == 0xF9000000 and (((word(o) >> 10) & 0xFFF) * 8) == left_off
            for o in range(max(ping_bounds[0], exhaust_calls[0] - 0x30), exhaust_calls[0], 4)
        ):
            raise RuntimeError("keepAlives.ping: scheduleAfterStartLocked call is not preceded by pingsLeft update")
        exit_specs = [(exhaust_calls[0], entry_exhausted_va, "exhausted")] + [
            (c, entry_failed_va, f"failed #{i + 1}") for i, c in enumerate(stop_calls)
        ]
        for call_off, target_va, tag in exit_specs:
            ret_off = next((r for r in all_ping_rets if 0 < r - call_off <= 0x60), None)
            if ret_off is None:
                raise RuntimeError(f"keepAlives.ping: no ret within 0x60B after {tag} call at {hex(VM_BASE + call_off)}")
            sites.append(
                PatchSite(
                    "cache-keepalive",
                    f"modelapiccpa.(*keepAlives).ping -> publish {tag} keepalive telemetry",
                    VM_BASE + ret_off,
                    ret_off,
                    ret_bytes,
                    encode_b(VM_BASE + ret_off, target_va),
                )
            )
    else:
        raise RuntimeError(f"keepAlives.ping: expected 4 mapdelete_faststr calls or v1.5.28 stopLocked exits, found {len(ping_del_calls)}")

    stop_del_calls = _calls_to(data, stop_bounds, mapdel_off)
    stop_rets = find_rets(stop_bounds, cave_entry_offs)
    stop_hit_ret = next((r for r in stop_rets if stop_del_calls and 0 < r - stop_del_calls[0] <= 0x20), None)
    stop_miss_rets = [r for r in stop_rets if r != stop_hit_ret]
    if len(stop_del_calls) != 1 or stop_hit_ret is None or len(stop_miss_rets) != 1:
        raise RuntimeError(f"keepAlives.stopLocked: expected 1 hit ret and 1 miss ret, found {len(stop_rets)}")
    sites.append(
        PatchSite(
            "cache-keepalive",
            "modelapiccpa.(*keepAlives).stopLocked -> clear keepalive telemetry on stop",
            VM_BASE + stop_hit_ret,
            stop_hit_ret,
            ret_bytes,
            encode_b(VM_BASE + stop_hit_ret, entry_clear_va),
        )
    )
    sites.append(
        PatchSite(
            "cache-keepalive",
            "modelapiccpa.(*keepAlives).stopLocked -> clear stale keepalive telemetry on miss exit",
            VM_BASE + stop_miss_rets[0],
            stop_miss_rets[0],
            ret_bytes,
            encode_b(VM_BASE + stop_miss_rets[0], entry_clear_va),
        )
    )

    # 9. Expose CacheKeepalive on types.StatusLineData and populate it on BuildStatusLineData return.
    orig_sf = struct.pack("<QQ", orig_internal_name_va, orig_internal_type_va)
    patched_sf = struct.pack("<QQ", abi_name_va, int_type_va)
    if last_nm == "statusLineDataInternal" and bytes(data[last_slot_off : last_slot_off + 16]) != orig_sf:
        raise RuntimeError("types.StatusLineData trailing StructField has unexpected Name/Typ pointers")
    sites.append(
        PatchSite(
            "cache-keepalive",
            'types.StatusLineData -> map trailing slot to CacheKeepalive `json:"cache_keepalive,omitempty"`',
            VM_BASE + last_slot_off,
            last_slot_off,
            orig_sf,
            patched_sf,
        )
    )

    bsl_rets = find_rets(funcs["BuildStatusLineData"], cave_entry_offs)
    if len(bsl_rets) != 1:
        raise RuntimeError(f"store.BuildStatusLineData: expected 1 ret, found {len(bsl_rets)}")
    sites.append(
        PatchSite(
            "cache-keepalive",
            "store.BuildStatusLineData -> populate StatusLineData.CacheKeepalive from in-process telemetry",
            VM_BASE + bsl_rets[0],
            bsl_rets[0],
            ret_bytes,
            encode_b(VM_BASE + bsl_rets[0], sl_read_va),
        )
    )

    return tuple(sites)
