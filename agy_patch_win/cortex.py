"""Windows x86-64 resolvers for Cortex, updater, resume, monitors, prompts, and subagent models."""

from __future__ import annotations

import struct

from agy_patch.cortex import CONTEXT_WINDOW_PRESETS, DEFAULT_AUTO_COMPACT_SPEC

from . import disasm, prompt_templates
from .caves import (
    AUTO_COMPACT_LEAF_ROOM,
    FUNC_FLAG_CAVE,
    ctx_state_vas,
    pclntab_func_flag_offset,
    render_logo_cave_layout,
)
from .pe import PEInfo
from .x64 import (
    NOP,
    PatchSite,
    assemble_x64,
    decode_jcc_target,
    decode_rel32,
    encode_jcc_rel8,
    encode_jcc_rel32,
    encode_jmp_rel8,
    encode_jmp_rel32,
    find_all,
    find_calls_to,
    find_rip_leas,
    find_unique_anchor,
    nops,
    recoverable,
)


def _encode_auto_compact_leaf(leaf_va: int, env_seed_va: int) -> bytes:
    """Encode the call-free `AutoCompactOverrideSpec` leaf honoring live TUI choice & seeding `env_seed`.

    Inputs on entry (from `strings.TrimSpace` return): `rax = str.ptr`, `rbx = str.len`.
    - If `ctx_choice` (`env_seed_va + 1`) is in 1..4, return preset `("256K","375K","512K","700K")[choice-1]`.
    - Else if `rbx == 0` (env unset), write `env_seed = 3` (512K) and return `"512K"`.
    - Else match 4-byte case-insensitive preset (`256K`/`375K`/`512K`/`700K`), store 1..4 (or 0) to `env_seed`,
      and return the original `(rax, rbx)` untouched.
    """
    ctx_choice_va = env_seed_va + 1
    presets_blob = b"".join(CONTEXT_WINDOW_PRESETS)
    ops: list = [
        ("rip_mem", b"\x0f\xb6\x0d", ctx_choice_va),        # movzx ecx, byte ptr [rip -> ctx_choice]
        b"\x85\xc9",                                         # test ecx, ecx
        ("jcc8", 0x4, ".check_env"),                         # je .check_env
        b"\xff\xc9",                                         # dec ecx
        b"\x83\xf9\x03",                                     # cmp ecx, 3
        ("jcc8", 0x7, ".check_env"),                         # ja .check_env
        ("lea64", (0x48, 0x05), ".presets"),                 # lea rax, [rip -> .presets]
        b"\x48\x8d\x04\x88",                                 # lea rax, [rax + rcx*4]
        b"\xbb\x04\x00\x00\x00",                             # mov ebx, 4
        b"\xc9\xc3",                                         # leave; ret
        ".check_env",
        b"\x48\x85\xdb",                                     # test rbx, rbx
        ("jcc8", 0x5, ".non_empty"),                         # jne .non_empty
        b"\xb2\x03",                                         # mov dl, 3 (512K seed)
        ("rip_mem", b"\x88\x15", env_seed_va),               # mov byte ptr [rip -> env_seed], dl
        ("lea64", (0x48, 0x05), ".preset_512k"),             # lea rax, [rip -> "512K"]
        b"\xbb" + struct.pack("<I", len(DEFAULT_AUTO_COMPACT_SPEC)),  # mov ebx, 4
        b"\xc9\xc3",                                         # leave; ret
        ".non_empty",
        b"\x31\xd2",                                         # xor edx, edx (seed = 0)
        b"\x48\x83\xfb\x04",                                 # cmp rbx, 4
        ("jcc8", 0x5, ".store_seed"),                        # jne .store_seed
        b"\x8b\x08",                                         # mov ecx, dword ptr [rax]
        b"\x81\xc9\x00\x00\x00\x20",                         # or ecx, 0x20000000 (lowercase 4th byte)
        ("lea64", (0x48, 0x35), ".presets"),                 # lea rsi, [rip -> .presets]
        b"\xbf\x01\x00\x00\x00",                             # mov edi, 1
        ".loop",
        b"\x44\x8b\x06",                                     # mov r8d, dword ptr [rsi]
        b"\x41\x81\xc8\x00\x00\x00\x20",                     # or r8d, 0x20000000
        b"\x44\x39\xc1",                                     # cmp ecx, r8d
        ("jcc8", 0x4, ".matched"),                           # je .matched
        b"\x48\x83\xc6\x04",                                 # add rsi, 4
        b"\xff\xc7",                                         # inc edi
        b"\x83\xff\x04",                                     # cmp edi, 4
        ("jcc8", 0x6, ".loop"),                              # jbe .loop
        ("jmp8", ".store_seed"),
        ".matched",
        b"\x89\xfa",                                         # mov edx, edi
        ".store_seed",
        ("rip_mem", b"\x88\x15", env_seed_va),               # mov byte ptr [rip -> env_seed], dl
        b"\xc9\xc3",                                         # leave; ret
        ".presets",
        presets_blob[:8],
        ".preset_512k",
        presets_blob[8:],
    ]
    leaf_bytes = assemble_x64(leaf_va, ops)
    if len(leaf_bytes) > AUTO_COMPACT_LEAF_ROOM:
        raise RuntimeError(f"AutoCompactOverrideSpec leaf ({len(leaf_bytes)}B) exceeds {AUTO_COMPACT_LEAF_ROOM}B")
    return leaf_bytes


def _encode_jcc_sized(pc_va: int, target_va: int, cc: int, insn_len: int) -> bytes:
    if insn_len == 2:
        return encode_jcc_rel8(pc_va, target_va, cc)
    if insn_len == 6:
        return encode_jcc_rel32(pc_va, target_va, cc)
    raise RuntimeError(f"Unsupported jcc instruction width: {insn_len}")


def _encode_checkpoint_clear_stub(stub_va: int, success_va: int) -> bytes:
    """Encode 17B call-free leaf clearing `expCp.MaxTokenLimit` (`[rax+0xc]`) before `MergeConfigsDedup`."""
    #   test rax, rax                 ; 48 85 c0
    #   je   +7                       ; 74 07
    #   mov  dword ptr [rax+0xc], 0   ; c7 40 0c 00 00 00 00
    #   jmp  success_va               ; e9 <rel32>
    core = bytes.fromhex("4885c07407c7400c00000000")
    return core + encode_jmp_rel32(stub_va + len(core), success_va)


def _checkpoint_override_sites(
    data: bytes | bytearray, pe: PEInfo, funcs: dict[str, tuple[int, int]]
) -> tuple[PatchSite, ...]:
    """Site #7b. Keep the configured threshold when Cortex merges an experiment into the defaults."""
    caller = funcs["applyFeatureProviderCheckpointOverrideConfig"]
    helper = funcs.get("applyCheckpointExperimentOverride")
    if helper is None:
        # <= v1.5.29 inline layout inside applyFeatureProviderCheckpointOverrideConfig
        tail_hits = [
            o
            for o in range(caller[0], caller[1] - 8)
            if data[o : o + 4] == b"\x48\x8b\x5c\x24" and data[o + 5 : o + 8] == b"\x48\x89\xc1"
        ]
        if len(tail_hits) != 1:
            raise RuntimeError(f"Site 7b (MergeConfigsDedup prep): expected 1 anchor, found {len(tail_hits)}")
        tail_off = tail_hits[0]
        call_off = None
        for cand in range(tail_off - 32, tail_off - 20):
            if data[cand] == 0xE8 and cand + 5 <= tail_off:
                after = data[cand + 5 : tail_off]
                if after[:3] == b"\x48\x85\xdb" or after[:5] == b"\x48\x85\xc0\x74\x07":
                    call_off = cand
                    break
        if call_off is None:
            raise RuntimeError("Site 7b: could not locate getConfigFromFeatureProvider call before MergeConfigsDedup")
        s7b_off = call_off + 5
        slot_len = tail_off - s7b_off
        s7b_core = bytes.fromhex("4885c07407c7400c00000000")
        if slot_len < len(s7b_core):
            raise RuntimeError(f"Site 7b slot ({slot_len}B) too small")
        s7b_patched = s7b_core + nops(slot_len - len(s7b_core))
        s7b_cur = bytes(data[s7b_off:tail_off])
        return (
            PatchSite(
                "context-window",
                "config.applyFeatureProviderCheckpointOverrideConfig -> zero expCp.MaxTokenLimit",
                pe.off_to_va(s7b_off),
                s7b_off,
                None if s7b_cur == s7b_patched else s7b_cur,
                s7b_patched,
            ),
        )

    # v1.5.30+: checkpoint experiment merge moved to shared `applyCheckpointExperimentOverride`.
    # The error path returns the default config directly; intercept only the successful handoff to MergeConfigsDedup.
    if len(find_calls_to(data, pe, caller, pe.off_to_va(helper[0]))) != 1:
        raise RuntimeError("Site 7b: expected one call to applyCheckpointExperimentOverride")
    for sym in ("getConfigFromFeatureProvider", "mergeConfigsDedup", "checkpointMaxTokenLimit"):
        if sym not in funcs:
            raise RuntimeError(f"Site 7b: missing {sym}")
    fetch_calls = find_calls_to(data, pe, helper, pe.off_to_va(funcs["getConfigFromFeatureProvider"][0]))
    merge_calls = find_calls_to(data, pe, helper, pe.off_to_va(funcs["mergeConfigsDedup"][0]))
    if len(fetch_calls) != 1 or len(merge_calls) != 1 or fetch_calls[0] >= merge_calls[0]:
        raise RuntimeError("Site 7b: expected one experiment fetch followed by one merge")
    fetch_off, merge_off = fetch_calls[0], merge_calls[0]

    getter_off = funcs["checkpointMaxTokenLimit"][0]
    if bytes(data[getter_off : getter_off + 12]) != bytes.fromhex("4885c074048b400cc331c0c3"):
        raise RuntimeError("Site 7b: CheckpointConfig.GetMaxTokenLimit no longer reads uint32 at +0xc")

    # Locate the `success` block right before `call MergeConfigsDedup`:
    #   mov rbx, [rsp+disp] ; mov rcx, rax ; lea rax, [rip+dict] ; [align nop] ; call MergeConfigsDedup
    succ_hits: list[tuple[int, bytes]] = []
    scan_lo = max(fetch_off + 5, merge_off - 32)
    for o in range(scan_lo, merge_off - 12):
        if data[o : o + 4] == b"\x48\x8b\x5c\x24" and data[o + 5 : o + 11] == b"\x48\x89\xc1\x48\x8d\x05":
            succ_hits.append((o, b"\x48\x8b\x44\x24" + bytes([data[o + 4]]) + b"\xc9\xc3"))
        elif data[o : o + 4] == b"\x48\x8b\x9c\x24" and data[o + 8 : o + 14] == b"\x48\x89\xc1\x48\x8d\x05":
            succ_hits.append((o, b"\x48\x8b\x84\x24" + bytes(data[o + 4 : o + 8]) + b"\xc9\xc3"))
    if len(succ_hits) != 1:
        raise RuntimeError(f"Site 7b: expected 1 MergeConfigsDedup prep block, found {len(succ_hits)}")
    success_off, fallback_bytes = succ_hits[0]
    spare_len = len(fallback_bytes)
    fallback_off = success_off - spare_len
    if fallback_off <= fetch_off + 5 or bytes(data[fallback_off:success_off]) != fallback_bytes:
        raise RuntimeError("Site 7b: missing expected default-return fallback block before MergeConfigsDedup")
    if bytes(data[merge_off + 5 : merge_off + 7]) != b"\xc9\xc3":
        raise RuntimeError("Site 7b: expected `leave; ret` after MergeConfigsDedup")
    spare_off = merge_off + 7
    if spare_off + spare_len > helper[1]:
        raise RuntimeError("Site 7b: duplicate default-return block extends past helper bounds")

    success_va = pe.off_to_va(success_off)
    fallback_va = pe.off_to_va(fallback_off)
    spare_va = pe.off_to_va(spare_off)

    # Locate the `err == nil` branch right after `call getConfigFromFeatureProvider`: `test rbx, rbx; je <success|spare>`
    check_test = fetch_off + 5
    if bytes(data[check_test : check_test + 3]) != b"\x48\x85\xdb":
        raise RuntimeError("Site 7b: expected `test rbx, rbx` after getConfigFromFeatureProvider")
    check_off = check_test + 3
    check_va = pe.off_to_va(check_off)
    check_dec = decode_jcc_target(data, check_off, check_va)
    if check_dec is None or check_dec[0] != 0x4 or check_dec[2] not in (success_va, spare_va):
        raise RuntimeError("Site 7b: unexpected error-check branch after getConfigFromFeatureProvider")
    check_len = check_dec[1]

    # Locate the single disabled-experiment branch (`test al, al; je <spare|fallback>`) before `fetch`.
    guards: list[tuple[int, int]] = []
    for o in range(helper[0], fetch_off - 3):
        if data[o : o + 2] == b"\x84\xc0":
            j_off = o + 2
            dec = decode_jcc_target(data, j_off, pe.off_to_va(j_off))
            if dec is not None and dec[0] == 0x4 and dec[2] in (spare_va, fallback_va):
                guards.append((j_off, dec[1]))
    if len(guards) != 1:
        raise RuntimeError(f"Site 7b: expected 1 disabled-experiment branch, found {len(guards)}")
    guard_off, guard_len = guards[0]
    guard_va = pe.off_to_va(guard_off)

    # Ensure nothing else in `helper` jumps into `[spare_va, spare_va + spare_len)`.
    if disasm.HAS_ICED_X86:
        for ins_off, insn in disasm.decode_function(data, pe, helper):
            if ins_off in (guard_off, check_off):
                continue
            target = insn.near_branch_target
            if target and spare_va <= target < spare_va + spare_len:
                raise RuntimeError(f"Site 7b: unexpected branch into spare block from {hex(ins_off)}")

    # Place the 17B clear-and-return stub in trailing `int3` padding of `helper` (fallback: `.text` tail cave).
    stub_len = 17
    stub_off: int | None = None
    if data[spare_off] == 0xE9:
        existing_va = decode_rel32(data, spare_off, spare_va, 0xE9)
        if existing_va is not None:
            existing_off = pe.try_va_to_off(existing_va)
            if existing_off is not None and bytes(data[existing_off : existing_off + stub_len]) == _encode_checkpoint_clear_stub(
                existing_va, success_va
            ):
                stub_off = existing_off
    if stub_off is None:
        if bytes(data[spare_off : spare_off + spare_len]) != fallback_bytes:
            raise RuntimeError("Site 7b: spare block does not match duplicate default-return epilogue")
        pad_start = helper[1]
        while pad_start > helper[0] and data[pad_start - 1] == 0xCC:
            pad_start -= 1
        if helper[1] - pad_start >= stub_len:
            stub_off = pad_start
        else:
            text_sec = pe.section(".text")
            text_end = text_sec.raw_ptr + text_sec.raw_size
            cave_start, cave_end = pe.text_tail_cave(data)
            ac_reserved = (text_end - AUTO_COMPACT_LEAF_ROOM) & ~0xF
            cand = (cave_start + 15) & ~0xF
            if cand + stub_len <= min(cave_end, ac_reserved):
                stub_off = cand
            else:
                raise RuntimeError(
                    f"Site 7b: insufficient int3 tail ({helper[1] - pad_start}B) and .text cave for {stub_len}B stub"
                )

    stub_va = pe.off_to_va(stub_off)
    stub_bytes = _encode_checkpoint_clear_stub(stub_va, success_va)
    spare_patched = encode_jmp_rel32(spare_va, stub_va) + nops(spare_len - 5)
    label = "config.applyCheckpointExperimentOverride"
    return (
        PatchSite(
            "context-window",
            f"{label} -> share default return when disabled",
            guard_va,
            guard_off,
            _encode_jcc_sized(guard_va, spare_va, 0x4, guard_len),
            _encode_jcc_sized(guard_va, fallback_va, 0x4, guard_len),
        ),
        PatchSite(
            "context-window",
            f"{label} -> check token limit only on success",
            check_va,
            check_off,
            _encode_jcc_sized(check_va, success_va, 0x4, check_len),
            _encode_jcc_sized(check_va, spare_va, 0x4, check_len),
        ),
        PatchSite(
            "context-window",
            f"{label} -> detour success path to clear MaxTokenLimit",
            spare_va,
            spare_off,
            fallback_bytes,
            spare_patched,
        ),
        PatchSite(
            "context-window",
            f"{label} -> clear non-nil experiment MaxTokenLimit before merge",
            stub_va,
            stub_off,
            recoverable(data, stub_off, stub_bytes),
            stub_bytes,
        ),
    )


def _resolve_context_window_sites(
    data: bytes | bytearray, pe: PEInfo, funcs: dict[str, tuple[int, int]]
) -> tuple[PatchSite, ...]:
    """Sites #7a-#7e: remove 256K/64K clamps and default AutoCompactOverrideSpec to '512K'."""
    sites: list[PatchSite] = []

    # #7a. utils.GetCheckpointConfig -> bypass min(threshold, 0x3e800) ceiling
    #   cmp src32, 0x3e800 ; mov dst32, 0x3e800 ; cmovb dst32, src32 -> mov dst32, src32; nop*...
    gc_bounds = funcs["GetCheckpointConfig"]
    s7a_stock: bytes | None = None
    s7a_patched: bytes | None = None
    if disasm.HAS_ICED_X86:
        gc_non_nop = [
            (off, insn) for off, insn in disasm.decode_function(data, pe, gc_bounds) if not disasm.is_nop_insn(insn)
        ]
        sem_hits: list[tuple[int, int, int, int]] = []
        for i in range(len(gc_non_nop) - 2):
            off0, ins0 = gc_non_nop[i]
            _, ins1 = gc_non_nop[i + 1]
            off2, ins2 = gc_non_nop[i + 2]
            if (
                ins0.mnemonic == disasm.Mnemonic.CMP
                and ins0.op0_kind == disasm.OpKind.REGISTER
                and ins0.op0_register in disasm.GPR32_REGS
                and disasm.is_imm_op(ins0.op1_kind)
                and int(ins0.immediate(1)) == 0x3E800
                and ins1.mnemonic == disasm.Mnemonic.MOV
                and ins1.op0_kind == disasm.OpKind.REGISTER
                and ins1.op0_register in disasm.GPR32_REGS
                and disasm.is_imm_op(ins1.op1_kind)
                and int(ins1.immediate(1)) == 0x3E800
                and ins2.mnemonic == disasm.Mnemonic.CMOVB
                and ins2.op0_kind == disasm.OpKind.REGISTER
                and ins2.op1_kind == disasm.OpKind.REGISTER
                and ins2.op0_register == ins1.op0_register
                and ins2.op1_register == ins0.op0_register
            ):
                span = (off2 + len(ins2)) - off0
                sem_hits.append((off0, span, ins1.op0_register, ins0.op0_register))
        if len(sem_hits) == 1:
            s7a_off, span, dst32, src32 = sem_hits[0]
            s7a_stock = bytes(data[s7a_off : s7a_off + span])
            mov_bytes = disasm.encode_mov_r32_r32(dst32, src32, pe.off_to_va(s7a_off))
            s7a_patched = mov_bytes + nops(span - len(mov_bytes))
        else:
            patched_hits = []
            for i in range(len(gc_non_nop) - 1):
                off0, ins0 = gc_non_nop[i]
                off1, ins1 = gc_non_nop[i + 1]
                if (
                    ins0.mnemonic == disasm.Mnemonic.MOV
                    and ins0.op0_kind == disasm.OpKind.REGISTER
                    and ins0.op1_kind == disasm.OpKind.REGISTER
                    and ins0.op0_register in disasm.GPR32_REGS
                    and ins0.op1_register in disasm.GPR32_REGS
                    and off1 - (off0 + len(ins0)) >= 10
                    and ins1.mnemonic == disasm.Mnemonic.MOV
                    and ins1.op1_register == ins0.op0_register
                    and ins1.memory_base == disasm.Register.RSP
                ):
                    patched_hits.append((off0, off1 - off0))
            if len(patched_hits) != 1:
                raise RuntimeError(
                    f"GetCheckpointConfig: expected 1 256K clamp site, found stock={len(sem_hits)} patched={len(patched_hits)}"
                )
            s7a_off, span = patched_hits[0]
            s7a_patched = bytes(data[s7a_off : s7a_off + span])
    else:
        s7a_stock = bytes.fromhex("81fa00e80300be00e803000f42f2")
        s7a_patched = bytes.fromhex("89d6") + nops(len(s7a_stock) - 2)
        stock_hits = find_all(data, s7a_stock, gc_bounds)
        if len(stock_hits) == 1:
            s7a_off = stock_hits[0]
        else:
            patched_hits = [
                o for o in find_all(data, s7a_patched, gc_bounds) if data[o + len(s7a_patched) : o + len(s7a_patched) + 3] == b"\x89\x74\x24"
            ]
            if len(patched_hits) != 1:
                raise RuntimeError(f"GetCheckpointConfig: expected 1 256K clamp site, found stock={len(stock_hits)} patched={len(patched_hits)}")
            s7a_off = patched_hits[0]
    sites.append(
        PatchSite(
            "context-window",
            "utils.GetCheckpointConfig -> remove 256K (0x3e800) ceiling",
            pe.off_to_va(s7a_off),
            s7a_off,
            s7a_stock,
            s7a_patched,
        )
    )

    sites.extend(_checkpoint_override_sites(data, pe, funcs))

    # #7c. TrajectoryChatConverter.getMaxTokensForStep -> bypass 0x8 / 0x13 64K clamp
    gm_bounds = funcs["getMaxTokensForStep"]
    s7c_orig: bytes | None = None
    if disasm.HAS_ICED_X86:
        gm_non_nop = [
            (off, insn) for off, insn in disasm.decode_function(data, pe, gm_bounds) if not disasm.is_nop_insn(insn)
        ]
        gm_sem: list[tuple[int, int, int]] = []
        for i in range(len(gm_non_nop) - 3):
            off0, ins0 = gm_non_nop[i]
            _, ins1 = gm_non_nop[i + 1]
            _, ins2 = gm_non_nop[i + 2]
            off3, ins3 = gm_non_nop[i + 3]
            if (
                ins0.mnemonic == disasm.Mnemonic.CMP
                and ins0.op0_kind == disasm.OpKind.REGISTER
                and ins0.op0_register in disasm.GPR32_REGS
                and disasm.is_imm_op(ins0.op1_kind)
                and int(ins0.immediate(1)) == 0x8
                and ins1.mnemonic == disasm.Mnemonic.JE
                and ins2.mnemonic == disasm.Mnemonic.CMP
                and ins2.op0_kind == disasm.OpKind.REGISTER
                and ins2.op0_register == ins0.op0_register
                and disasm.is_imm_op(ins2.op1_kind)
                and int(ins2.immediate(1)) == 0x13
                and ins3.mnemonic == disasm.Mnemonic.JNE
            ):
                span = (off3 + len(ins3)) - off0
                gm_sem.append((off0, span, ins3.near_branch_target))
        if len(gm_sem) == 1:
            s7c_off, span, target_va = gm_sem[0]
            s7c_orig = bytes(data[s7c_off : s7c_off + span])
            s7c_patched = encode_jmp_rel8(pe.off_to_va(s7c_off), target_va) + nops(span - 2)
        else:
            id_hits = [
                o
                for o in range(gm_bounds[0], gm_bounds[1] - 10)
                if data[o] == 0xEB and data[o + 2 : o + 10] == nops(8) and data[o - 1] == 0x90
            ]
            if len(id_hits) != 1:
                raise RuntimeError(f"Site 7c: expected 1 match, found stock={len(gm_sem)} patched={len(id_hits)}")
            s7c_off = id_hits[0]
            s7c_patched = bytes(data[s7c_off : s7c_off + 10])
    else:
        s7c_stock_prefix = bytes.fromhex("83f808740583f81375")
        gm_hits = find_all(data, s7c_stock_prefix, gm_bounds)
        if len(gm_hits) == 1:
            s7c_off = gm_hits[0]
            rel = struct.unpack_from("<b", data, s7c_off + 9)[0]
            target_off = s7c_off + 10 + rel
            s7c_orig = bytes(data[s7c_off : s7c_off + 10])
            s7c_patched = encode_jmp_rel8(pe.off_to_va(s7c_off), pe.off_to_va(target_off)) + nops(8)
        else:
            # Idempotent detection: `eb <rel8> + 8*NOP` right after `nop` (`90`) before `mov rcx, [rsp+...]`
            id_hits = [
                o
                for o in range(gm_bounds[0], gm_bounds[1] - 10)
                if data[o] == 0xEB and data[o + 2 : o + 10] == nops(8) and data[o - 1] == 0x90
            ]
            if len(id_hits) != 1:
                raise RuntimeError(f"Site 7c: expected 1 match, found stock={len(gm_hits)} patched={len(id_hits)}")
            s7c_off = id_hits[0]
            s7c_patched = bytes(data[s7c_off : s7c_off + 10])
            s7c_orig = None
    sites.append(
        PatchSite(
            "context-window",
            "TrajectoryChatConverter.getMaxTokensForStep -> disable 64K USER_INPUT clamp",
            pe.off_to_va(s7c_off),
            s7c_off,
            s7c_orig,
            s7c_patched,
        )
    )

    # #7d. serializers.DefaultSerializer.stepToMessage -> zero limit for STEP_TYPE_USER_INPUT (0xe)
    sm_bounds = funcs["stepToMessage"]
    if disasm.HAS_ICED_X86:
        sm_non_nop = [
            (off, insn) for off, insn in disasm.decode_function(data, pe, sm_bounds) if not disasm.is_nop_insn(insn)
        ]
        sm_sem: list[tuple[int, int, int]] = []
        for i in range(len(sm_non_nop) - 3):
            _, ins0 = sm_non_nop[i]
            _, ins1 = sm_non_nop[i + 1]
            off2, ins2 = sm_non_nop[i + 2]
            off3, ins3 = sm_non_nop[i + 3]
            if (
                ins0.mnemonic == disasm.Mnemonic.CMP
                and ins0.op0_kind == disasm.OpKind.REGISTER
                and ins0.op0_register in disasm.GPR32_REGS
                and disasm.is_imm_op(ins0.op1_kind)
                and int(ins0.immediate(1)) == 0xE
                and ins1.mnemonic == disasm.Mnemonic.JNE
                and ins2.op0_kind == disasm.OpKind.REGISTER
                and ins3.mnemonic == disasm.Mnemonic.JMP
                and off3 - off2 >= 2
            ):
                dst_reg = ins2.op0_register
                if dst_reg in disasm.GPR64_REGS:
                    dst_reg = disasm.GPR32_REGS[disasm.GPR64_REGS.index(dst_reg)]
                if dst_reg in disasm.GPR32_REGS:
                    sm_sem.append((off2, off3 - off2, dst_reg))
        if len(sm_sem) != 1:
            raise RuntimeError(f"Site 7d (stepToMessage cmp r32, 0xe): expected 1 hit, found {len(sm_sem)}")
        s7d_off, span, dst32 = sm_sem[0]
        xor_bytes = disasm.encode_xor_r32_r32(dst32, pe.off_to_va(s7d_off))
        s7d_patched = xor_bytes + nops(span - len(xor_bytes))
    else:
        sm_lo, sm_hi = sm_bounds
        sm_fb: list[tuple[int, int, bytes]] = []
        valid_xor_lo = {0xC0, 0xC9, 0xD2, 0xDB, 0xF6, 0xFF}  # eax,ecx,edx,ebx,esi,edi
        valid_xor_hi = valid_xor_lo | {0xE4, 0xED}  # r8d..r15d
        for off in range(sm_lo, sm_hi - 16):
            if data[off] == 0x83 and 0xF8 <= data[off + 1] <= 0xFF and data[off + 2] == 0x0E:
                cmp_len = 3
            elif (
                data[off] == 0x41
                and data[off + 1] == 0x83
                and 0xF8 <= data[off + 2] <= 0xFF
                and data[off + 3] == 0x0E
            ):
                cmp_len = 4
            else:
                continue
            jne_off = off + cmp_len
            if data[jne_off] != 0x75:
                continue
            rel = data[jne_off + 1]
            if rel < 4 or rel > 0x20:
                continue
            body_off = jne_off + 2
            next_cmp_off = body_off + rel
            if next_cmp_off + cmp_len + 8 > sm_hi:
                continue
            if data[next_cmp_off - 2] != 0xEB:  # jmp short at end of 0xe case
                continue
            cmp17 = bytes(data[off : off + cmp_len - 1]) + b"\x17"
            if bytes(data[next_cmp_off : next_cmp_off + cmp_len]) != cmp17:
                continue
            jne2_off = next_cmp_off + cmp_len
            if data[jne2_off] != 0x75:
                continue
            rel2 = data[jne2_off + 1]
            xor_off = jne2_off + 2
            xor_len = rel2 - 2
            if xor_len == 2 and data[xor_off] == 0x31 and data[xor_off + 1] in valid_xor_lo and data[xor_off + 2] == 0xEB:
                xor_bytes = bytes(data[xor_off : xor_off + 2])
            elif (
                xor_len == 3
                and data[xor_off] == 0x45
                and data[xor_off + 1] == 0x31
                and data[xor_off + 2] in valid_xor_hi
                and data[xor_off + 3] == 0xEB
            ):
                xor_bytes = bytes(data[xor_off : xor_off + 3])
            else:
                continue
            span = rel - 2
            if span >= len(xor_bytes):
                sm_fb.append((body_off, span, xor_bytes))
        if len(sm_fb) != 1:
            raise RuntimeError(f"Site 7d (stepToMessage cmp r32, 0xe fallback): expected 1 hit, found {len(sm_fb)}")
        s7d_off, span, xor_bytes = sm_fb[0]
        s7d_patched = xor_bytes + nops(span - len(xor_bytes))
    sites.append(
        PatchSite(
            "context-window",
            "DefaultSerializer.stepToMessage -> disable 64K USER_INPUT clamp",
            pe.off_to_va(s7d_off),
            s7d_off,
            None if bytes(data[s7d_off : s7d_off + len(s7d_patched)]) == s7d_patched else bytes(data[s7d_off : s7d_off + len(s7d_patched)]),
            s7d_patched,
        )
    )

    # #7e. store.AutoCompactOverrideSpec -> honor live TUI preset choice, seed env_seed, default "512K"
    # Put 5B `jmp leaf_va` inside trailing `int3` padding of AutoCompactOverrideSpec, and jump to it from epilogue `c9 c3`.
    ac_start, ac_end = funcs["autoCompactOverrideSpec"]
    getenv_va = pe.off_to_va(funcs["osGetenv"][0])
    trim_va = pe.off_to_va(funcs["stringsTrimSpace"][0])
    g_calls = find_calls_to(data, pe, (ac_start, ac_end), getenv_va)
    t_calls = find_calls_to(data, pe, (ac_start, ac_end), trim_va)
    if len(g_calls) != 1 or len(t_calls) != 1 or t_calls[0] < g_calls[0]:
        raise RuntimeError("AutoCompactOverrideSpec: unexpected os.Getenv / strings.TrimSpace layout")
    epi_off = t_calls[0] + 5
    epi_bytes = bytes(data[epi_off : epi_off + 2])
    if epi_bytes not in (b"\xc9\xc3",) and epi_bytes[0] != 0xEB:
        raise RuntimeError(f"AutoCompactOverrideSpec: unexpected epilogue bytes {epi_bytes.hex()}")

    if epi_bytes[0] == 0xEB:
        relay_off = epi_off + 2 + struct.unpack_from("<b", data, epi_off + 1)[0]
        relay_va = pe.off_to_va(relay_off)
    else:
        pad_start = ac_end
        while pad_start > ac_start and data[pad_start - 1] == 0xCC:
            pad_start -= 1
        if ac_end - pad_start < 5:
            raise RuntimeError(f"AutoCompactOverrideSpec: insufficient int3 tail ({ac_end - pad_start}B) for relay")
        relay_off = pad_start
        relay_va = pe.off_to_va(relay_off)

    env_seed_va, _ = ctx_state_vas(data, pe, funcs)
    logo_layout = render_logo_cave_layout(funcs)
    leaf_off = logo_layout["auto_compact_leaf"]
    leaf_va = pe.off_to_va(leaf_off)
    leaf_bytes = _encode_auto_compact_leaf(leaf_va, env_seed_va)
    relay_bytes = encode_jmp_rel32(relay_va, leaf_va)
    epi_patched = encode_jmp_rel8(pe.off_to_va(epi_off), relay_va)

    logo_flag_off = pclntab_func_flag_offset(
        data, pe, funcs["halloweenRenderLogoWith"][0], funcs["isAsyncSafePoint"], funcs["unwinderResolveInternal"]
    )

    sites.extend(
        (
            PatchSite(
                "context-window",
                "pclntab -> mark halloween.renderLogoWith leaf cave FuncFlagAsm | FuncFlagTopFrame (0x05)",
                pe.off_to_va(logo_flag_off),
                logo_flag_off,
                b"\x00",
                bytes([FUNC_FLAG_CAVE]),
            ),
            PatchSite(
                "context-window",
                'store.AutoCompactOverrideSpec -> branch epilogue to preset/default-"512K" relay',
                pe.off_to_va(epi_off),
                epi_off,
                b"\xc9\xc3",
                epi_patched,
            ),
            PatchSite(
                "context-window",
                "store.AutoCompactOverrideSpec -> relay jump to halloween.renderLogoWith leaf",
                relay_va,
                relay_off,
                b"\xCC" * 5,
                relay_bytes,
            ),
            PatchSite(
                "context-window",
                'halloween.renderLogoWith -> AutoCompactOverrideSpec leaf (TUI preset / "512K" default)',
                leaf_va,
                leaf_off,
                recoverable(data, leaf_off, leaf_bytes),
                leaf_bytes,
            ),
        )
    )
    return tuple(sites)


def _resolve_auto_update_sites(
    data: bytes | bytearray, pe: PEInfo, funcs: dict[str, tuple[int, int]]
) -> tuple[PatchSite, ...]:
    """Disable silent background updates in updater.triggerUpdateShared while keeping manual `agy update`."""
    tu_bounds = funcs["triggerUpdateShared"]
    env_va = pe.off_to_va(funcs["envIsOnOrDefault"][0])
    calls = find_calls_to(data, pe, tu_bounds, env_va)
    if len(calls) != 1:
        raise RuntimeError(f"updater.triggerUpdateShared: expected 1 env.IsOnOrDefault call, found {len(calls)}")
    ge_call = calls[0]

    # Stock pattern before `call env.IsOnOrDefault`:
    #   lea rax, [rip -> "AGY_CLI_DISABLE_AUTO_UPDATE"] (7B: 48 8d 05 <disp32>)
    #   mov ebx, 0x1b                                   (5B: bb 1b 00 00 00)
    #   xor ecx, ecx                                    (2B: 31 c9)
    #   [optional alignment nop(s)]
    #   call env.IsOnOrDefault
    pos = ge_call
    while pos > tu_bounds[0] and data[pos - 1] == 0x90:
        pos -= 1
    if pos < tu_bounds[0] + 14 or data[pos - 7 : pos] != b"\xbb\x1b\x00\x00\x00\x31\xc9":
        raise RuntimeError("updater.triggerUpdateShared: expected `mov ebx, 0x1b; xor ecx, ecx` before env.IsOnOrDefault")
    lea_off = pos - 14

    # Decode disabled target VA from `test cl, cl; jne disabled_va` (`84 c9` + jcc cc==5) after `call env.IsOnOrDefault`.
    disabled_va = None
    for off in range(ge_call + 5, min(tu_bounds[1], ge_call + 0x28)):
        if data[off : off + 2] == b"\x84\xc9":
            res = decode_jcc_target(data, off + 2, pe.off_to_va(off + 2))
            if res is not None and res[0] == 5:
                disabled_va = res[2]
                break
    if disabled_va is None:
        raise RuntimeError("updater.triggerUpdateShared: failed to locate disabled target after env.IsOnOrDefault")

    patched = encode_jmp_rel32(pe.off_to_va(lea_off), disabled_va) + nops(2)
    cur = bytes(data[lea_off : lea_off + 7])
    if cur != patched:
        if data[lea_off : lea_off + 3] != b"\x48\x8d\x05":
            raise RuntimeError("updater.triggerUpdateShared: expected `lea rax, [rip+disp]` at !force entry")
        env_str_va = pe.off_to_va(lea_off) + 7 + struct.unpack_from("<i", data, lea_off + 3)[0]
        env_off = pe.va_to_off(env_str_va)
        if bytes(data[env_off : env_off + 27]) != b"AGY_CLI_DISABLE_AUTO_UPDATE":
            raise RuntimeError("updater.triggerUpdateShared: env.IsOnOrDefault key is not AGY_CLI_DISABLE_AUTO_UPDATE")
    return (
        PatchSite(
            "auto-update",
            "updater.triggerUpdateShared -> disable silent background auto-updates",
            pe.off_to_va(lea_off),
            lea_off,
            None if cur == patched else cur,
            patched,
        ),
    )


def _resolve_auto_resume_sites(
    data: bytes | bytearray, pe: PEInfo, funcs: dict[str, tuple[int, int]]
) -> tuple[PatchSite, ...]:
    """Return nil slice `(0, 0, 0)` at `InterruptedConversationIDs` entry."""
    fn_start, fn_end = funcs["interruptedConversationIDs"]
    if fn_end - fn_start < 7:
        raise RuntimeError("InterruptedConversationIDs smaller than 7 bytes")
    nil_slice = bytes.fromhex("31c031db31c9c3")  # xor eax,eax; xor ebx,ebx; xor ecx,ecx; ret
    return (
        PatchSite(
            "auto-resume",
            "jetbox_summaries_store.(*Store).InterruptedConversationIDs -> return nil slice",
            pe.off_to_va(fn_start),
            fn_start,
            recoverable(data, fn_start, nil_slice),
            nil_slice,
        ),
    )


def _resolve_monitor_sites(
    data: bytes | bytearray, pe: PEInfo, funcs: dict[str, tuple[int, int]]
) -> tuple[PatchSite, ...]:
    """Disable synchronous pre-tool monitors by returning false at `isMonitorEnabled` entry."""
    sym_key = "isMonitorEnabledCore" if "isMonitorEnabledCore" in funcs else "isMonitorEnabled"
    fn_start, fn_end = funcs[sym_key]
    if fn_end - fn_start < 3:
        raise RuntimeError(f"{sym_key} smaller than 3 bytes")
    ret_false = bytes.fromhex("31c0c3")  # xor eax, eax; ret
    head = bytes(data[fn_start : fn_start + 4])
    if bytes(data[fn_start : fn_start + 3]) != ret_false and head != bytes.fromhex("493b6610"):
        raise RuntimeError(f"{sym_key} unexpected prologue: {head.hex()}")
    label_pkg = "core" if sym_key == "isMonitorEnabledCore" else "agent_monitoring"
    return (
        PatchSite(
            "tool-monitors",
            f"{label_pkg}.isMonitorEnabled -> false (disable pre-tool monitors)",
            pe.off_to_va(fn_start),
            fn_start,
            recoverable(data, fn_start, ret_false),
            ret_false,
        ),
    )


def _resolve_work_efficiently_sites(
    data: bytes | bytearray, pe: PEInfo, funcs: dict[str, tuple[int, int]]
) -> tuple[PatchSite, ...]:
    """Suppress `<work_efficiently>` prompt section and verify the deprecated reminder hook stays empty."""
    si_start, si_end = funcs["workEfficientlyShouldInclude"]
    if si_end - si_start < 6:
        raise RuntimeError("WorkEfficientlySection.ShouldInclude smaller than 6 bytes")
    si_stock = bytes.fromhex("b801000000c3")  # mov eax, 1; ret
    si_patched = bytes.fromhex("b800000000c3")  # mov eax, 0; ret
    if bytes(data[si_start : si_start + 6]) not in (si_stock, si_patched):
        raise RuntimeError("WorkEfficientlySection.ShouldInclude unexpected entry bytes")

    si_site = PatchSite(
        "work-efficiently",
        "mixins.(*WorkEfficientlySection).ShouldInclude -> false",
        pe.off_to_va(si_start),
        si_start,
        si_stock,
        si_patched,
    )

    init_bounds = funcs["prehooksInit"]
    dep_bounds = funcs["prehooksDeprecatedEmptyHook"]
    dep_va = pe.off_to_va(dep_bounds[0])
    hook_name = b"work_efficiently_reminder"

    # Verify `prehooks.init` binds `"work_efficiently_reminder"` (len 25 = 0x19) to `deprecatedEmptyHook.func1`:
    #   lea rdx, [rip -> dep_va]        (7B)
    #   mov [rax], rdx                  (3B: 48 89 10)
    #   mov qword ptr [rax+0x10], 0x19  (8B: 48 c7 40 10 19 00 00 00)
    #   lea rdx, [rip -> hook_name]     (7B)
    #   mov [rax+8], rdx                (4B: 48 89 50 08)
    bound: list[int] = []
    for lea_off, rex, modrm, tva in find_rip_leas(data, pe, init_bounds):
        if tva != dep_va or lea_off + 29 > init_bounds[1]:
            continue
        if data[lea_off + 7 : lea_off + 18] != b"\x48\x89\x10\x48\xc7\x40\x10" + struct.pack("<I", len(hook_name)):
            continue
        name_lea_off = lea_off + 18
        if data[name_lea_off : name_lea_off + 3] != bytes([rex, 0x8D, modrm]):
            continue
        name_va = pe.off_to_va(name_lea_off + 7) + struct.unpack_from("<i", data, name_lea_off + 3)[0]
        name_off = pe.try_va_to_off(name_va)
        if (
            name_off is not None
            and bytes(data[name_off : name_off + len(hook_name)]) == hook_name
            and data[name_lea_off + 7 : name_lea_off + 11] == b"\x48\x89\x50\x08"
        ):
            bound.append(lea_off)

    # Verify `deprecatedEmptyHook.func1` returns `(nil, nil)` (`xor eax,eax; xor ebx,ebx; xor ecx,ecx; leave; ret`).
    nil_ret = bytes.fromhex("31c031db31c9c9c3")
    dep_rets = [o for o in find_all(data, b"\xc9\xc3", dep_bounds)]
    dep_ret_ok = bool(dep_rets) and all(
        r >= dep_bounds[0] + 6 and bytes(data[r - 6 : r + 2]) == nil_ret for r in dep_rets
    )
    if len(bound) != 1 or not dep_ret_ok:
        raise RuntimeError(
            f"work-efficiently: deprecatedEmptyHook verification failed (bound={len(bound)}, ret_ok={dep_ret_ok})"
        )
    return (si_site,)


def _resolve_subagent_model_sites(
    data: bytes | bytearray, pe: PEInfo, funcs: dict[str, tuple[int, int]]
) -> tuple[PatchSite, ...]:
    """Bypass 'enable-subagent-dropdown-models' gate in populatePlatformModels."""
    pm = funcs["populatePlatformModels"]
    map_va = pe.off_to_va(funcs["mapaccess2Faststr"][0])
    sub_key = (
        "subagentModelsFromAvailableLower"
        if "subagentModelsFromAvailableLower" in funcs
        else "subagentModelsFromAvailable"
    )
    sub_va = pe.off_to_va(funcs[sub_key][0])
    flag = b"enable-subagent-dropdown-models"

    flag_calls: list[int] = []
    for call_off in find_calls_to(data, pe, pm, map_va):
        # Preceding instructions: lea rax,[rip+..]; lea rcx,[rip+disp -> flag]; mov edi, 0x1f (bf 1f 00 00 00)
        if call_off < pm[0] + 15:
            continue
        if data[call_off - 5 : call_off] == bytes.fromhex("bf1f000000") and data[call_off - 12 : call_off - 9] == bytes.fromhex("488d0d"):
            rcx_va = pe.off_to_va(call_off - 12) + 7 + struct.unpack_from("<i", data, call_off - 9)[0]
            rcx_off = pe.try_va_to_off(rcx_va)
            if rcx_off is not None and bytes(data[rcx_off : rcx_off + len(flag)]) == flag:
                flag_calls.append(call_off)
    if len(flag_calls) != 1:
        raise RuntimeError(f"populatePlatformModels: expected 1 dropdown flag lookup, found {len(flag_calls)}")

    gate_off = flag_calls[0] + 5  # test bl, bl; je false_branch -> 4B
    sub_calls = [c for c in find_calls_to(data, pe, pm, sub_va) if c > gate_off]
    if len(sub_calls) != 2:
        raise RuntimeError(f"populatePlatformModels: expected 2 {sub_key} calls, found {len(sub_calls)}")

    # True branch sits immediately before sub_calls[0]:
    # - <= v1.5.26: `mov rax, [rsp+disp8]; call SubagentModelsFromAvailableModels`
    # - v1.5.28+:   `mov rax, [rsp+disp8/32]; lea rbx, [rip+disp32 -> filterFn]; [nop...]; call subagentModelsFromAvailableModels`
    first_call = sub_calls[0]
    true_target_off: int | None = None
    if data[first_call - 5 : first_call - 1] == b"\x48\x8b\x44\x24":
        true_target_off = first_call - 5
    else:
        # Strip optional alignment NOPs immediately before `call` (`90`, `66 90`, `0f 1f ...`).
        pos = first_call
        while pos > gate_off:
            if data[pos - 1] == 0x90:
                pos -= 2 if (pos >= 2 and data[pos - 2] == 0x66) else 1
            elif pos >= 3 and data[pos - 3 : pos] == b"\x0f\x1f\x00":
                pos -= 3
            elif pos >= 4 and data[pos - 4 : pos - 1] == b"\x0f\x1f\x40":
                pos -= 4
            elif pos >= 5 and data[pos - 5 : pos - 1] == b"\x0f\x1f\x44\x00":
                pos -= 5
            else:
                break
        if pos >= pm[0] + 12 and data[pos - 7 : pos - 4] == b"\x48\x8d\x1d":  # lea rbx, [rip + disp32]
            lea_off = pos - 7
            if lea_off >= pm[0] + 5 and data[lea_off - 5 : lea_off - 1] == b"\x48\x8b\x44\x24":
                true_target_off = lea_off - 5
            elif lea_off >= pm[0] + 8 and data[lea_off - 8 : lea_off - 4] == b"\x48\x8b\x84\x24":
                true_target_off = lea_off - 8
    if true_target_off is None:
        raise RuntimeError("populatePlatformModels: unexpected instruction before first SubagentModels call")

    patched = encode_jmp_rel8(pe.off_to_va(gate_off), pe.off_to_va(true_target_off)) + nops(2)
    cur = bytes(data[gate_off : gate_off + 4])
    if cur != patched and cur[:3] != bytes.fromhex("84db74"):
        raise RuntimeError(f"populatePlatformModels: unexpected gate bytes {cur.hex()}")
    return (
        PatchSite(
            "subagent-models",
            'cortex.(*CascadeManager).populatePlatformModels -> bypass "enable-subagent-dropdown-models" gate',
            pe.off_to_va(gate_off),
            gate_off,
            None if cur == patched else cur,
            patched,
        ),
    )


def _resolve_tui_brand_sites(
    data: bytes | bytearray, pe: PEInfo, funcs: dict[str, tuple[int, int]]
) -> tuple[PatchSite, ...]:
    """Update the TUI banner & UI brand title from `"Antigravity CLI"` to `"Antigravity Neo"`."""
    fn_start, fn_end = funcs["BannerWithInfo"]
    rdata = pe.section(".rdata")
    r_lo = rdata.va
    r_hi = rdata.va + rdata.raw_size
    stock_str = b"Antigravity CLI"
    patched_str = b"Antigravity Neo"

    hits: list[tuple[int, int]] = []
    seen: set[int] = set()
    for off in range(fn_start, fn_end - 7):
        if data[off] in (0x48, 0x4C) and data[off + 1] == 0x8D and (data[off + 2] & 0xC7) == 0x05:
            target_va = pe.off_to_va(off + 7) + struct.unpack_from("<i", data, off + 3)[0]
            if r_lo <= target_va <= r_hi - len(stock_str):
                str_off = pe.va_to_off(target_va)
                chunk = bytes(data[str_off : str_off + len(stock_str)])
                if chunk in (stock_str, patched_str) and str_off not in seen:
                    seen.add(str_off)
                    hits.append((target_va, str_off))

    if len(hits) != 1:
        raise RuntimeError(f'BannerWithInfo: expected 1 `"Antigravity CLI"` string ref, found {len(hits)}')

    target_va, str_off = hits[0]
    return (
        PatchSite(
            "tui-brand",
            'render.BannerWithInfo -> display "Antigravity Neo" in TUI banner & UI',
            target_va,
            str_off,
            stock_str,
            patched_str,
        ),
    )


def _resolve_prompt_pins_sites(
    data: bytes | bytearray, pe: PEInfo, funcs: dict[str, tuple[int, int]]
) -> tuple[PatchSite, ...]:
    """Bypass the Mendel `freeze-customization-prompt` gate in `customizations.(*PromptPins).lookupOrPin`."""
    fn_start, fn_end = funcs["promptPinsLookupOrPin"]
    rdata = pe.section(".rdata")
    r_lo = rdata.va
    r_hi = rdata.va + rdata.raw_size
    flag_str = b"freeze-customization-prompt"

    flag_lea_offs: list[int] = []
    scan_end = min(fn_end, fn_start + 0x300)
    for off in range(fn_start, scan_end - 7):
        if data[off : off + 3] == b"\x48\x8d\x0d":  # lea rcx, [rip + disp32]
            target_va = pe.off_to_va(off + 7) + struct.unpack_from("<i", data, off + 3)[0]
            if r_lo <= target_va <= r_hi - len(flag_str):
                str_off = pe.va_to_off(target_va)
                if bytes(data[str_off : str_off + len(flag_str)]) == flag_str:
                    flag_lea_offs.append(off)
    if len(flag_lea_offs) != 1:
        raise RuntimeError(
            f"PromptPins.lookupOrPin: expected 1 `freeze-customization-prompt` ref, found {len(flag_lea_offs)}"
        )

    flag_lea_off = flag_lea_offs[0]
    # Expect `mov rbx, rdx` (`48 89 d3`) immediately before `lea rcx, [rip -> flag]`
    # and the 7B `lea rax, [rip + maptype]` (`48 8d 05 <4B>`) right before that.
    if data[flag_lea_off - 3 : flag_lea_off] != b"\x48\x89\xd3":
        raise RuntimeError("PromptPins.lookupOrPin: expected `mov rbx, rdx` before flag string load")
    gate_off = flag_lea_off - 10
    if gate_off < fn_start:
        raise RuntimeError("PromptPins.lookupOrPin: gate offset before function start")

    def _skip_align_nops(pos: int, limit: int) -> int:
        while pos < limit:
            if data[pos] == 0x90:
                pos += 1
            elif pos + 2 <= limit and data[pos : pos + 2] == b"\x66\x90":
                pos += 2
            elif pos + 3 <= limit and data[pos : pos + 3] == b"\x0f\x1f\x00":
                pos += 3
            elif pos + 4 <= limit and data[pos : pos + 3] == b"\x0f\x1f\x40":
                pos += 4
            elif pos + 5 <= limit and data[pos : pos + 4] == b"\x0f\x1f\x44\x00":
                pos += 5
            elif pos + 6 <= limit and data[pos : pos + 5] == b"\x66\x0f\x1f\x44\x00":
                pos += 6
            elif pos + 7 <= limit and data[pos : pos + 3] == b"\x0f\x1f\x80":
                pos += 7
            elif pos + 8 <= limit and data[pos : pos + 4] == b"\x0f\x1f\x84\x00":
                pos += 8
            elif pos + 9 <= limit and data[pos : pos + 5] == b"\x66\x0f\x1f\x84\x00":
                pos += 9
            else:
                break
        return pos

    # Find the final `cmp byte ptr [rdx], 0; [align nop...]; je rel32` ending the flag gate.
    win_hi = min(fn_end, flag_lea_off + 0x90)
    resume_hits: list[int] = []
    for cmp_off in find_all(data, b"\x80\x3a\x00", (flag_lea_off, win_hi)):
        je_off = _skip_align_nops(cmp_off + 3, min(win_hi, cmp_off + 19))
        if je_off + 6 <= win_hi and data[je_off : je_off + 2] == b"\x0f\x84":
            resume_hits.append(je_off + 6)
    if len(resume_hits) != 1:
        raise RuntimeError(
            f"PromptPins.lookupOrPin: expected 1 final bool-flag check (`cmp byte [rdx],0; je`), found {len(resume_hits)}"
        )
    resume_off = resume_hits[0]
    gate_va = pe.off_to_va(gate_off)
    resume_va = pe.off_to_va(resume_off)
    if -128 <= (resume_va - (gate_va + 2)) <= 127:
        patched = encode_jmp_rel8(gate_va, resume_va) + nops(5)
    else:
        patched = encode_jmp_rel32(gate_va, resume_va) + nops(2)
    cur = bytes(data[gate_off : gate_off + 7])
    if cur == patched:
        orig: bytes | None = None
    elif cur[:3] == b"\x48\x8d\x05":
        orig = cur
    else:
        raise RuntimeError(f"PromptPins.lookupOrPin: unexpected 7B bytes at gate {hex(gate_off)}: {cur.hex()}")

    return (
        PatchSite(
            "prompt-pins",
            "customizations.(*PromptPins).lookupOrPin -> enable freeze-customization-prompt (1h idle / 4h max)",
            pe.off_to_va(gate_off),
            gate_off,
            orig,
            patched,
        ),
    )


def _resolve_custom_models_enabled_site(
    data: bytes | bytearray,
    pe: PEInfo,
    fn_bounds: tuple[int, int],
    label: str,
) -> PatchSite:
    """Patch a `CustomModelsEnabled` method (preserving `b.cloud != nil -> false`) to return true locally."""
    cme_start, cme_end = fn_bounds
    jets_hits = find_all(data, b"jets", (cme_start, cme_end))
    if len(jets_hits) != 1:
        raise RuntimeError(f"{label}: expected 1 `jets` immediate, found {len(jets_hits)}")
    xor_win = (jets_hits[0], min(cme_end, jets_hits[0] + 0x28))
    cme_patched = b"\xb8\x01\x00\x00\x00\x90"  # mov eax, 1; nop
    candidates: list[tuple[int, bytes | None]] = []
    for pos in sorted(set(find_all(data, b"\x31\xc9", xor_win) + find_all(data, b"\x31\xc0", xor_win))):
        cme_off = pos + 2
        if cme_off + 7 > cme_end or data[cme_off + 6] != 0xC3:
            continue
        cme_cur = bytes(data[cme_off : cme_off + 6])
        if cme_cur == cme_patched:
            candidates.append((cme_off, None))
        elif cme_cur[:2] == b"\x0f\xb6" and cme_cur[4:6] == b"\x09\xc8":
            candidates.append((cme_off, cme_cur))
    if len(candidates) != 1:
        raise RuntimeError(f"{label}: expected 1 `xor; movzx; or eax,ecx; ret` tail after `jets`, found {len(candidates)}")
    cme_off, cme_orig = candidates[0]
    return PatchSite(
        "oauth-custom-models",
        f"{label} -> return true for local OAuth sessions",
        pe.off_to_va(cme_off),
        cme_off,
        cme_orig,
        cme_patched,
    )


def _resolve_oauth_custom_models_sites(
    data: bytes | bytearray, pe: PEInfo, funcs: dict[str, tuple[int, int]]
) -> tuple[PatchSite, ...]:
    """Unlock customModels & hubCustomModels (jetski_state.pbtxt) in Google OAuth CLI & ACP sessions.

    Enables mixing Google OAuth models (e.g. Gemini 4 Neon via CCPA) with `gemini-api://`
    custom models routed through `GOOGLE_GEMINI_BASE_URL` + `GEMINI_API_KEY` (e.g. local
    Magpie DeepSeek routing groups) in the same session, ACP server, and native `/swarm`.
    """
    sites: list[PatchSite] = []

    # 1. backend.(*ServerBackend).CustomModelsEnabled (+ inlined ACP serverTurns wrappers if present)
    sites.append(
        _resolve_custom_models_enabled_site(
            data, pe, funcs["CustomModelsEnabled"], "backend.(*ServerBackend).CustomModelsEnabled"
        )
    )
    for opt_key, opt_label in (
        ("acpServerTurnsPtrCustomModelsEnabled", "acp/server.(*serverTurns).CustomModelsEnabled"),
        ("acpServerTurnsValCustomModelsEnabled", "acp/server.serverTurns.CustomModelsEnabled"),
    ):
        if opt_key in funcs:
            sites.append(_resolve_custom_models_enabled_site(data, pe, funcs[opt_key], opt_label))

    # 2. backend.(*ServerBackend).appendCustomModels:
    # Anchor on the inlined `"jets"` check followed by `cmp byte ptr [rax+disp8], 0; je rel32`
    # (`80 78 <disp8> 00 0f 84 <rel32>`) and NOP the 6-byte `je`.
    acm_start, acm_end = funcs["appendCustomModels"]
    acm_scan_end = min(acm_end, acm_start + 0xA0)
    acm_jets = find_all(data, b"jets", (acm_start, acm_scan_end))
    if len(acm_jets) != 1:
        raise RuntimeError(f"appendCustomModels: expected 1 `jets` immediate, found {len(acm_jets)}")
    acm_je_hits: list[int] = []
    for pos in range(acm_jets[0], min(acm_scan_end, acm_jets[0] + 0x38) - 9):
        if data[pos] == 0x80 and data[pos + 1] == 0x78 and data[pos + 3] == 0x00:
            je_pos = pos + 4
            tail = bytes(data[je_pos : je_pos + 6])
            if tail[:2] == b"\x0f\x84" or tail == nops(6):
                acm_je_hits.append(je_pos)
    if len(acm_je_hits) != 1:
        raise RuntimeError(
            f"appendCustomModels: expected 1 `cmp byte [rax+off], 0; je` gate, found {len(acm_je_hits)}"
        )
    acm_off = acm_je_hits[0]
    acm_patched = nops(6)
    acm_cur = bytes(data[acm_off : acm_off + 6])
    acm_orig = None if acm_cur == acm_patched else acm_cur
    sites.append(
        PatchSite(
            "oauth-custom-models",
            "backend.(*ServerBackend).appendCustomModels -> include customModels in OAuth sessions",
            pe.off_to_va(acm_off),
            acm_off,
            acm_orig,
            acm_patched,
        )
    )

    # 3. backend.ResolveModel:
    # Anchor on `"Resolving model %s"` string ref in `.rdata`, then find the first
    # `test r8, r8` (`84 <modrm>`) + 6-byte `je rel32` (or 6x NOP) gating customModelsResolver.
    rm_start, rm_end = funcs["ResolveModel"]
    rdata = pe.section(".rdata")
    r_lo = rdata.va
    r_hi = rdata.va + rdata.raw_size
    rm_str = b"Resolving model %s"
    rm_lea_hits: list[int] = []
    for off in range(rm_start, min(rm_end, rm_start + 0x160) - 7):
        if data[off] in (0x48, 0x4C) and data[off + 1] == 0x8D and (data[off + 2] & 0xC7) == 0x05:
            target_va = pe.off_to_va(off + 7) + struct.unpack_from("<i", data, off + 3)[0]
            if r_lo <= target_va <= r_hi - len(rm_str):
                str_off = pe.va_to_off(target_va)
                if bytes(data[str_off : str_off + len(rm_str)]) == rm_str:
                    rm_lea_hits.append(off)
    if len(rm_lea_hits) != 1:
        raise RuntimeError(
            f"ResolveModel: expected 1 `Resolving model %s` string ref, found {len(rm_lea_hits)}"
        )
    rm_win_lo = rm_lea_hits[0] + 7
    rm_win_hi = min(rm_end, rm_win_lo + 0x40)
    rm_je_hits: list[int] = []
    for pos in range(rm_win_lo, rm_win_hi - 7):
        if data[pos] == 0x84 and (data[pos + 1] & 0xC0) == 0xC0:  # test r8, r8
            reg = data[pos + 1] & 0x07
            if ((data[pos + 1] >> 3) & 0x07) == reg:
                je_pos = pos + 2
                tail = bytes(data[je_pos : je_pos + 6])
                if tail[:2] == b"\x0f\x84" or tail == nops(6):
                    rm_je_hits.append(je_pos)
    if len(rm_je_hits) != 1:
        raise RuntimeError(
            f"ResolveModel: expected 1 `test r8, r8; je` allowCustomModels gate, found {len(rm_je_hits)}"
        )
    rm_off = rm_je_hits[0]
    rm_patched = nops(6)
    rm_cur = bytes(data[rm_off : rm_off + 6])
    rm_orig = None if rm_cur == rm_patched else rm_cur
    sites.append(
        PatchSite(
            "oauth-custom-models",
            "backend.ResolveModel -> always include customModelsResolver in model resolution",
            pe.off_to_va(rm_off),
            rm_off,
            rm_orig,
            rm_patched,
        )
    )

    # 4. store.(*Manager).AllowCustomModels:
    # Leaf getter: `movzx eax, byte ptr [rax+disp]; ret` -> `mov eax, 1; nop...; ret`.
    acm_mgr_start, acm_mgr_end = funcs["AllowCustomModels"]
    ret_off = data.find(b"\xc3", acm_mgr_start, min(acm_mgr_end, acm_mgr_start + 0x10))
    if ret_off < acm_mgr_start + 5:
        raise RuntimeError(f"AllowCustomModels: unexpected getter layout (ret at +{ret_off - acm_mgr_start})")
    getter_len = ret_off - acm_mgr_start
    mgr_patched = b"\xb8\x01\x00\x00\x00" + nops(getter_len - 5)
    mgr_cur = bytes(data[acm_mgr_start:ret_off])
    if mgr_cur == mgr_patched:
        mgr_orig: bytes | None = None
    elif mgr_cur[:2] == b"\x0f\xb6":
        mgr_orig = mgr_cur
    else:
        raise RuntimeError(f"AllowCustomModels: unexpected getter bytes: {mgr_cur.hex()}")
    sites.append(
        PatchSite(
            "oauth-custom-models",
            "store.(*Manager).AllowCustomModels -> return true",
            pe.off_to_va(acm_mgr_start),
            acm_mgr_start,
            mgr_orig,
            mgr_patched,
        )
    )

    # 5. language_server.(*hubCustomModels).watch:
    # Bypass the `clientName == "hub" && !useAntigravityName` guard between
    # `test rdi, rdi; je` (`48 85 ff 0f 84`) and `test rsi, rsi; je` (`48 85 f6 0f 84`)
    # so CLI/ACP sessions also watch `jetski_state.pbtxt` and expose custom models to `/swarm`.
    hw_start, hw_end = funcs["hubCustomModelsWatch"]
    hw_scan_end = min(hw_end, hw_start + 0x90)
    rdi_hits = find_all(data, b"\x48\x85\xff\x0f\x84", (hw_start, hw_scan_end))
    rsi_hits = find_all(data, b"\x48\x85\xf6\x0f\x84", (hw_start, hw_scan_end))
    if len(rdi_hits) != 1 or len(rsi_hits) != 1 or rsi_hits[0] <= rdi_hits[0] + 9:
        raise RuntimeError(
            f"hubCustomModels.watch: expected 1 rdi/rsi nil-guard pair, found rdi={len(rdi_hits)}, rsi={len(rsi_hits)}"
        )
    hw_gate_off = rdi_hits[0] + 9
    hw_resume_off = rsi_hits[0]
    skipped_span = bytes(data[hw_gate_off:hw_resume_off])
    if b"\x68\x75" not in skipped_span or b"\x80\x7a\x02\x62" not in skipped_span:
        raise RuntimeError("hubCustomModels.watch: skipped span missing expected `\"hub\"` literal check")
    hw_gate_va = pe.off_to_va(hw_gate_off)
    hw_resume_va = pe.off_to_va(hw_resume_off)
    if -128 <= (hw_resume_va - (hw_gate_va + 2)) <= 127:
        hw_patched = encode_jmp_rel8(hw_gate_va, hw_resume_va) + nops(3)
    else:
        hw_patched = encode_jmp_rel32(hw_gate_va, hw_resume_va)
    hw_cur = bytes(data[hw_gate_off : hw_gate_off + 5])
    if hw_cur == hw_patched:
        hw_orig: bytes | None = None
    elif hw_cur[:3] == b"\x48\x83\x7f" and hw_cur[4] == 0x03:
        hw_orig = hw_cur
    else:
        raise RuntimeError(f"hubCustomModels.watch: unexpected 5B gate bytes at {hex(hw_gate_off)}: {hw_cur.hex()}")
    sites.append(
        PatchSite(
            "oauth-custom-models",
            'language_server.(*hubCustomModels).watch -> enable jetski_state.pbtxt custom models in CLI/ACP /swarm',
            hw_gate_va,
            hw_gate_off,
            hw_orig,
            hw_patched,
        )
    )

    return tuple(sites)


def _resolve_prompt_template_sites(
    data: bytes | bytearray, pe: PEInfo, version: str, strict: bool
) -> tuple[PatchSite, ...]:
    """System prompt template overrides from `templates/v<version>/system_prompts/`."""
    return tuple(
        PatchSite(
            "prompt",
            f"{o.action} system_prompts/{o.name}",
            o.slot.va,
            o.slot.offset,
            o.original,
            o.patched,
        )
        for o in prompt_templates.resolve_overrides(data, pe, version, strict)
    )
