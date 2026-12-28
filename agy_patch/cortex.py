"""Cortex & language-server resolvers: context-window clamps, auto-update, auto-resume, tool monitors, work-efficiently, subagent models, and prompt templates."""

from __future__ import annotations

import struct

import prompt_templates

from .asm import (
    VM_BASE,
    PatchSite,
    _adrp_add_at,
    _calls_to,
    _recoverable,
    _sp_slot,
    assert_unreachable,
    branch_target,
    encode_adr,
    encode_adrp_add,
    encode_b,
    encode_b_cond,
    find_unique_anchor,
)
from .caves import AUTO_COMPACT_LEAF_ROOM, _auto_compact_leaf_base, _ctx_state_vas

DEFAULT_AUTO_COMPACT_SPEC = b"512K"
CONTEXT_WINDOW_PRESETS: tuple[bytes, ...] = (b"256K", b"375K", b"512K", b"700K")


def _checkpoint_override_sites(
    data: bytes | bytearray, funcs: dict[str, tuple[int, int]]
) -> tuple[PatchSite, ...]:
    """Site #7b. Keep the configured threshold when Cortex merges an experiment into the defaults."""
    caller = funcs["applyFeatureProviderCheckpointOverrideConfig"]
    helper = funcs["applyCheckpointExperimentOverride"]

    # Intercept only the successful handoff to MergeConfigsDedup; the error path returns defaults directly.
    if len(_calls_to(data, caller, helper[0])) != 1:
        raise RuntimeError("Site 7b: expected one call to applyCheckpointExperimentOverride")
    fetch = _calls_to(data, helper, funcs["getConfigFromFeatureProvider"][0])
    merge = _calls_to(data, helper, funcs["mergeConfigsDedup"][0])
    if len(fetch) != 1 or len(merge) != 1:
        raise RuntimeError("Site 7b: expected one experiment fetch and one merge")
    getter = funcs["checkpointMaxTokenLimit"][0]
    if data[getter : getter + 12] != bytes.fromhex("600000b4000c40b9c0035fd6"):
        raise RuntimeError("Site 7b: CheckpointConfig.GetMaxTokenLimit no longer reads uint32 at +12")

    # Stock has two identical default-return blocks. Share the error exit with the
    # disabled-experiment path, freeing three instructions for a nil-checked store.
    word = lambda o: struct.unpack_from("<I", data, o)[0]
    check = fetch[0] + 4
    success = merge[0] - 16
    fallback = success - 16
    spare = merge[0] + 16
    epilogue = data[fallback + 4 : success]
    if not (
        check < fallback and spare + 16 <= helper[1]
        and word(success) & 0xFFC003FF == 0xF94003E1  # ldr x1, [sp, #default]
        and word(fallback) == word(success) - 1  # ldr x0, [sp, #default]
        and word(success + 4) == 0xAA0003E2  # mov x2, x0
        and _adrp_add_at(data, success + 8, 0) is not None
        and word(fallback + 4) == 0xF85F83FD and word(fallback + 8) & 0xFFE00FFF == 0xF84007FE
        and word(fallback + 12) == 0xD65F03C0
        and epilogue == data[merge[0] + 4 : spare] and word(spare + 12) == 0xD65F03C0
    ):
        raise RuntimeError("Site 7b: checkpoint experiment merge or default exits changed")
    guards = [
        o for o in range(helper[0], fetch[0], 4)
        if word(o) & 0xFFF8001F == 0x36000000 and branch_target(word(o), o) in (spare, fallback)
    ]
    if len(guards) != 1:
        raise RuntimeError("Site 7b: expected one disabled-experiment branch")
    guard = guards[0]
    assert_unreachable(data, helper, (spare, spare + 16), "Site 7b", ignore=(guard, check))

    def cbz(reg: int, pc: int, target: int) -> bytes:
        return struct.pack("<I", 0xB4000000 | (((target - pc) // 4 & 0x7FFFF) << 5) | reg)

    def tbz(target: int) -> bytes:
        return struct.pack("<I", 0x36000000 | (((target - guard) // 4 & 0x3FFF) << 5))

    label = "config.applyCheckpointExperimentOverride"
    clear = cbz(0, spare, success) + bytes.fromhex("1f0c00b9") + encode_b(spare + 8, success)
    return (
        PatchSite("context-window", f"{label} -> share default return when disabled",
                  VM_BASE + guard, guard, tbz(spare), tbz(fallback)),
        PatchSite("context-window", f"{label} -> check token limit only on success",
                  VM_BASE + check, check, cbz(1, check, success), cbz(1, check, spare)),
        PatchSite("context-window", f"{label} -> clear non-nil experiment MaxTokenLimit before merge",
                  VM_BASE + spare, spare, bytes(data[fallback : fallback + 12]), clear),
    )


def _resolve_context_window_sites(
    data: bytes | bytearray, funcs: dict[str, tuple[int, int]]
) -> tuple[PatchSite, ...]:
    """Sites #7a-#7d: Remove Cortex 256K checkpointer ceilings and 64K USER_INPUT step clamps.

    v1.5.15 widened native `AGY_CLI_AUTO_COMPACT_OVERRIDE` across all eligible models with
    `/context` and `/model` display, retiring the old dead-flag `/model` selector and
    `BuildStatusLineData` sites (#1-#7, #1a-#2b). `hub-wrapper.sh` exports `AUTO_COMPACT_WINDOW`
    from `agy-neo.conf` as `AGY_CLI_AUTO_COMPACT_OVERRIDE`, and `statusline.sh` computes its
    usage percentage against the same effective threshold.
    """
    # 7a. utils.GetCheckpointConfig -> remove hardcoded min(threshold, 256000) (0x3e800) ceiling
    word = lambda o: struct.unpack_from("<I", data, o)[0]
    s7a_orig = bytes.fromhex("04009dd26400a0f27f00046b04009dd26400a0f26330849a")
    s7a_patched = bytes.fromhex("1f2003d5" * 6)
    g0, g1 = funcs["GetCheckpointConfig"]
    s7a_hits = [
        o
        for o in range(g0 + 4, g1 - 28, 4)
        if bytes(data[o : o + 24]) in (s7a_orig, s7a_patched)
        and (word(o - 4) & 0xFFC003FF) == 0xB94003E3  # ldr w3, [sp, #imm]
        and (word(o + 24) & 0xFFC003FF) == 0xB90003E3  # str w3, [sp, #imm]
    ]
    if len(s7a_hits) != 1:
        raise RuntimeError(
            f"Site 7a (GetCheckpointConfig 256K clamp): expected 1 match in {hex(g0)}..{hex(g1)}, found {len(s7a_hits)}"
        )
    s7a_off = s7a_hits[0]
    s7a_va = VM_BASE + s7a_off

    # 7c. chatconverters.(*TrajectoryChatConverter).getMaxTokensForStep -> disable 64K USER_INPUT step clamp
    s7c_off = find_unique_anchor(
        data,
        funcs["getMaxTokensForStep"],
        bytes.fromhex("1f200071600000541f4c007161010054"),
        "Site 7c (TrajectoryChatConverter.getMaxTokensForStep 64K clamp)",
    )
    s7c_va = VM_BASE + s7c_off

    # 7d. serializers.DefaultSerializer.stepToMessage -> route STEP_TYPE_USER_INPUT (0xe) to zero-limit branch
    s7d_start, s7d_end = funcs["stepToMessage"]
    s7d_hits = [
        o + 8
        for o in range(s7d_start, s7d_end - 32, 4)
        if (w0 := word(o)) & 0xFFFFFC00 == 0xB9800800  # ldrsw xRt, [xRn, #8]
        and word(o + 4) == (0x7100381F | ((reg := w0 & 0x1F) << 5))  # cmp wRt, #0xe (STEP_TYPE_USER_INPUT)
        and word(o + 8) in (0x540000C0, 0x54000060)  # b.eq +0x18 (stock) | +0x0c (patched)
        and word(o + 12) == (0x71005C1F | (reg << 5))  # cmp wRt, #0x17 (STEP_TYPE_SYSTEM_MESSAGE)
        and word(o + 16) == 0x54000061  # b.ne +0x0c (default limit)
        and (w5 := word(o + 20)) & 0xFFFFFFE0 == 0xAA1F03E0  # mov xLimit, xzr
        and (lim := w5 & 0x1F) != 31
        and word(o + 24) == 0x14000002  # b +0x08 (skip default limit)
        and (word(o + 28) & 0xFFE0FFFF) == (0xAA0003E0 | lim)  # mov xLimit, xDefault
        and word(o + 32) == (0xF100001F | (lim << 5))  # cmp xLimit, #0
    ]
    if len(s7d_hits) != 1:
        raise RuntimeError(
            f"Site 7d (DefaultSerializer.stepToMessage 64K clamp): expected 1 match in {hex(s7d_start)}..{hex(s7d_end)}, found {len(s7d_hits)}"
        )
    s7d_off = s7d_hits[0]
    s7d_va = VM_BASE + s7d_off

    # 7e. store.AutoCompactOverrideSpec -> honor live TUI preset choice (256K/375K/512K/700K),
    #     seed initial preset from AGY_CLI_AUTO_COMPACT_OVERRIDE, and default to "512K" when unset.
    ac_bounds = funcs["autoCompactOverrideSpec"]
    trim_calls = _calls_to(data, ac_bounds, funcs["stringsTrimSpace"][0])
    getenv_calls = _calls_to(data, ac_bounds, funcs["osGetenv"][0])
    if len(trim_calls) != 1 or len(getenv_calls) != 1 or trim_calls[0] != getenv_calls[0] + 4:
        raise RuntimeError(
            f"AutoCompactOverrideSpec: expected adjacent os.Getenv + strings.TrimSpace calls, found {len(getenv_calls)}/{len(trim_calls)}"
        )
    env_seed_va, _ = _ctx_state_vas(data, funcs)
    leaf_off = _auto_compact_leaf_base(funcs)
    leaf_va = VM_BASE + leaf_off
    pack = lambda *ws: struct.pack(f"<{len(ws)}I", *ws)
    cbz_w = lambda rt, pc, dst: 0x34000000 | ((((dst - pc) // 4) & 0x7FFFF) << 5) | rt
    cbnz_x = lambda rt, pc, dst: 0xB5000000 | ((((dst - pc) // 4) & 0x7FFFF) << 5) | rt

    # 35 instructions (140B) + 16B preset table ("256K375K512K700K") = 156B <= AUTO_COMPACT_LEAF_ROOM (176B).
    presets_va = leaf_va + 140
    check_env_va = leaf_va + 44
    non_empty_va = leaf_va + 68
    loop_body_va = leaf_va + 96
    matched_va = leaf_va + 128
    store_seed_va = leaf_va + 132
    code = bytearray()
    code += encode_adrp_add(leaf_va + len(code), env_seed_va, 2)            # +0x00: x2 = &env_seed ([x2,#1] = ctx_choice)
    code += pack(
        0x39400443,                                                         # +0x08: ldrb w3, [x2, #1]
        cbz_w(3, leaf_va + len(code) + 4, check_env_va),                    # +0x0c: cbz w3, check_env
        0x51000463,                                                         # +0x10: sub w3, w3, #1
        0x71000C7F,                                                         # +0x14: cmp w3, #3
    )
    code += encode_b_cond(leaf_va + len(code), check_env_va, 0x8)           # +0x18: b.hi check_env
    code += encode_adr(leaf_va + len(code), presets_va, 0)                  # +0x1c: adr x0, presets_va
    code += pack(
        0x8B030800,                                                         # +0x20: add x0, x0, x3, lsl #2
        0xD2800081,                                                         # +0x24: mov x1, #4
        0xD65F03C0,                                                         # +0x28: ret
    )
    assert leaf_va + len(code) == check_env_va
    code += pack(
        cbnz_x(1, leaf_va + len(code), non_empty_va),                       # +0x2c: cbnz x1, non_empty
        0x52800063,                                                         # +0x30: mov w3, #3 (512K seed)
        0x39000043,                                                         # +0x34: strb w3, [x2]
    )
    code += encode_adr(leaf_va + len(code), presets_va + 8, 0)              # +0x38: adr x0, "512K"
    code += pack(
        0xD2800081,                                                         # +0x3c: mov x1, #4
        0xD65F03C0,                                                         # +0x40: ret
    )
    assert leaf_va + len(code) == non_empty_va
    code += pack(
        0x52800003,                                                         # +0x44: mov w3, #0
        0xF100103F,                                                         # +0x48: cmp x1, #4
    )
    code += encode_b_cond(leaf_va + len(code), store_seed_va, 0x1)          # +0x4c: b.ne store_seed
    code += pack(
        0xB9400004,                                                         # +0x50: ldr w4, [x0]
        0x32030084,                                                         # +0x54: orr w4, w4, #0x20000000
    )
    code += encode_adr(leaf_va + len(code), presets_va, 5)                  # +0x58: adr x5, presets_va
    code += pack(0x52800026)                                                # +0x5c: mov w6, #1
    assert leaf_va + len(code) == loop_body_va
    code += pack(
        0xB84044A7,                                                         # +0x60: ldr w7, [x5], #4
        0x320300E7,                                                         # +0x64: orr w7, w7, #0x20000000
        0x6B07009F,                                                         # +0x68: cmp w4, w7
    )
    code += encode_b_cond(leaf_va + len(code), matched_va, 0x0)             # +0x6c: b.eq matched
    code += pack(
        0x110004C6,                                                         # +0x70: add w6, w6, #1
        0x710010DF,                                                         # +0x74: cmp w6, #4
    )
    code += encode_b_cond(leaf_va + len(code), loop_body_va, 0x9)           # +0x78: b.ls loop_body
    code += encode_b(leaf_va + len(code), store_seed_va)                    # +0x7c: b store_seed
    assert leaf_va + len(code) == matched_va
    code += pack(0x2A0603E3)                                                # +0x80: mov w3, w6
    assert leaf_va + len(code) == store_seed_va
    code += pack(
        0x39000043,                                                         # +0x84: strb w3, [x2]
        0xD65F03C0,                                                         # +0x88: ret
    )
    assert leaf_va + len(code) == presets_va
    leaf_bytes = bytes(code) + b"".join(CONTEXT_WINDOW_PRESETS)
    if len(leaf_bytes) > AUTO_COMPACT_LEAF_ROOM:
        raise RuntimeError(f"AutoCompactOverrideSpec leaf ({len(leaf_bytes)}B) exceeds {AUTO_COMPACT_LEAF_ROOM}B")
    ret_hits = [
        o
        for o in range(trim_calls[0] + 4, ac_bounds[1], 4)
        if word(o) == 0xD65F03C0 or bytes(data[o : o + 4]) == encode_b(VM_BASE + o, leaf_va)
    ]
    if len(ret_hits) != 1:
        raise RuntimeError(f"AutoCompactOverrideSpec: expected 1 epilogue ret after TrimSpace, found {len(ret_hits)}")
    s7e_off = ret_hits[0]
    s7e_va = VM_BASE + s7e_off
    s7e_patched = encode_b(s7e_va, leaf_va)

    return (
        PatchSite(
            domain="context-window",
            name="utils.GetCheckpointConfig -> remove 256K (0x3e800) ceiling",
            va=s7a_va,
            offset=s7a_off,
            original=s7a_orig,
            patched=s7a_patched,
        ),
        *_checkpoint_override_sites(data, funcs),
        PatchSite(
            domain="context-window",
            name="TrajectoryChatConverter.getMaxTokensForStep -> disable 64K USER_INPUT clamp",
            va=s7c_va,
            offset=s7c_off,
            original=bytes.fromhex("e11740f9210040f9"),
            patched=bytes.fromhex("e2031faa0a000014"),
        ),
        PatchSite(
            domain="context-window",
            name="DefaultSerializer.stepToMessage -> disable 64K STEP_TYPE_USER_INPUT clamp",
            va=s7d_va,
            offset=s7d_off,
            original=bytes.fromhex("c0000054"),
            patched=bytes.fromhex("60000054"),
        ),
        PatchSite(
            domain="context-window",
            name='store.AutoCompactOverrideSpec -> default to "512K" when AGY_CLI_AUTO_COMPACT_OVERRIDE is unset',
            va=s7e_va,
            offset=s7e_off,
            original=bytes.fromhex("c0035fd6"),
            patched=s7e_patched,
        ),
        PatchSite(
            domain="context-window",
            name='halloween.renderLogoWith -> AutoCompactOverrideSpec leaf: return "512K" when env override is unset',
            va=leaf_va,
            offset=leaf_off,
            original=_recoverable(data, leaf_off, leaf_bytes),
            patched=leaf_bytes,
        ),
    )


def _resolve_auto_update_sites(
    data: bytes | bytearray, funcs: dict[str, tuple[int, int]]
) -> tuple[PatchSite, ...]:
    """Disable silent background auto-updates inside the binary while leaving explicit `agy update` intact.

    `main.handleUpdateCommand` (`agy update`) calls `updater.runUpdateShared` directly; background
    auto-updates enter `updater.triggerUpdateShared` with `force=false` (w0=0), where upstream checks
    `env.IsOnOrDefault("AGY_CLI_DISABLE_AUTO_UPDATE", false)` and jumps to its disabled exit.
    Branching unconditionally to that disabled exit at the `!force` entry prevents background updates
    from silently overwriting the patched binary without requiring any shell env var.
    """
    word = lambda o: struct.unpack_from("<I", data, o)[0]
    tu_start, tu_end = funcs["triggerUpdateShared"]
    env_name = b"AGY_CLI_DISABLE_AUTO_UPDATE"
    mov_len = 0xD2800001 | (len(env_name) << 5)  # mov x1, #27

    env_calls = _calls_to(data, (tu_start, tu_end), funcs["envIsOnOrDefault"][0])
    if len(env_calls) != 1:
        raise RuntimeError(f"updater.triggerUpdateShared: expected 1 env.IsOnOrDefault call, found {len(env_calls)}")
    ge_call = env_calls[0]
    patch_off = ge_call - 16
    if word(ge_call - 8) != mov_len or word(ge_call - 4) != 0xAA1F03E2:  # mov x1, #27; mov x2, xzr
        raise RuntimeError("updater.triggerUpdateShared: expected `mov x1, #27; mov x2, xzr` before env.IsOnOrDefault")
    if (word(patch_off - 12) & 0xFFF8001F) != 0x36000000 or branch_target(word(patch_off - 12), patch_off - 12) != patch_off:
        raise RuntimeError("updater.triggerUpdateShared: expected `tbz w0, #0, env_check` before AGY_CLI_DISABLE_AUTO_UPDATE")
    exits = [
        branch_target(word(o), o)
        for o in range(ge_call + 4, min(tu_end, ge_call + 0x40), 4)
        if (word(o) & 0xFFF80000) == 0x37000000
        and (t := branch_target(word(o), o)) is not None
        and ge_call + 0x40 < t < tu_end
    ]
    if len(exits) != 1:
        raise RuntimeError(f"updater.triggerUpdateShared: expected 1 disabled-exit tbnz after env check, found {len(exits)}")
    disabled_exit = exits[0]
    patched = encode_b(VM_BASE + patch_off, VM_BASE + disabled_exit)
    if bytes(data[patch_off : patch_off + 4]) != patched:
        va = _adrp_add_at(data, patch_off, 0)
        if va is None or bytes(data[va - VM_BASE : va - VM_BASE + len(env_name)]) != env_name:
            raise RuntimeError("updater.triggerUpdateShared: env check argument is no longer AGY_CLI_DISABLE_AUTO_UPDATE")
    return (
        PatchSite(
            domain="auto-update",
            name="updater.triggerUpdateShared -> disable silent background auto-updates (keep manual `agy update`)",
            va=VM_BASE + patch_off,
            offset=patch_off,
            original=_recoverable(data, patch_off, patched),
            patched=patched,
        ),
    )


def _resolve_auto_resume_sites(
    data: bytes | bytearray, funcs: dict[str, tuple[int, int]]
) -> tuple[PatchSite, ...]:
    """Disable silent restart auto-resume to prevent concurrent `agy` processes from hijacking each other.

    Since `v1.5.20`, `language_server.(*Server).postAuthInit` checks `"enable-resume-conversations-from-restart"`
    and runs `postAuthInit.func4`, the sole caller of `jetbox_summaries_store.(*Store).InterruptedConversationIDs`.
    Because every CLI invocation (`agy`, `agy -p`, `agy models`) launches its own embedded Language Server over the
    shared `~/.gemini/antigravity-cli/conversation_summaries.db` and `conversationlease` is nil on local disk, any
    newly started process misclassifies live conversations in other processes as crashed and revives them in
    parallel—corrupting SQLite `step_index` state and canceling them on exit.

    `InterruptedConversationIDs` has Go ABI signature `func(*Store) []string`, returning `(x0=ptr, x1=len, x2=cap)`,
    and `postAuthInit.func4` exits immediately on `cbz x1`. Returning a nil slice (`mov x0, xzr; mov x1, xzr;
    mov x2, xzr; ret`, 16B) at entry is a zero-frame leaf with no unmapped call PCs (§5.5).
    """
    word = lambda o: struct.unpack_from("<I", data, o)[0]
    fn_start, fn_end = funcs["interruptedConversationIDs"]
    if fn_end - fn_start < 16:
        raise RuntimeError("jetbox_summaries_store.(*Store).InterruptedConversationIDs is smaller than 16 bytes")
    nil_slice = bytes.fromhex("e0031faae1031faae2031faac0035fd6")  # mov x0,xzr; mov x1,xzr; mov x2,xzr; ret
    head = bytes(data[fn_start : fn_start + 16])
    if head != nil_slice:
        w0, w1, w2, w3 = word(fn_start), word(fn_start + 4), word(fn_start + 8), word(fn_start + 12)
        large_frame = (
            w0 == 0xF9400B90  # ldr x16, [x28, #0x10]
            and (w1 & 0xFF8003FF) == 0xD10003F1  # sub x17, sp, #imm
            and w2 == 0xEB10023F  # cmp x17, x16
            and (w3 & 0xFF00001F) == 0x54000009  # b.ls morestack
        )
        small_frame = (
            w0 == 0xF9400B90  # ldr x16, [x28, #0x10]
            and w1 == 0xEB3063FF  # cmp sp, x16
            and (w2 & 0xFF00001F) == 0x54000009  # b.ls morestack
            and (w3 & 0xFFE00FFF) == 0xF8000FFE  # str x30, [sp, #-frame]!
        )
        if not (large_frame or small_frame):
            raise RuntimeError(
                f"jetbox_summaries_store.(*Store).InterruptedConversationIDs unexpected prologue: {head.hex()}"
            )
    return (
        PatchSite(
            domain="auto-resume",
            name="jetbox_summaries_store.(*Store).InterruptedConversationIDs -> return nil slice (disable cross-process restart auto-resume)",
            va=VM_BASE + fn_start,
            offset=fn_start,
            original=_recoverable(data, fn_start, nil_slice),
            patched=nil_slice,
        ),
    )


def _resolve_monitor_sites(data: bytes | bytearray, funcs: dict[str, tuple[int, int]]) -> tuple[PatchSite, ...]:
    """Disable synchronous pre-tool monitors regardless of embedded or remote Mendel config.

    Patching the embedded `MonitorsConfig` textproto (`enabled:false`) is overridden on OAuth
    sessions by `jetski.getMendelConfig` -> `MergeMonitorsConfig`. Every monitor factory gates on
    `agent_monitoring.isMonitorEnabled`; returning false at entry (`mov x0, xzr; ret`) disables
    both embedded and remote Mendel monitors cleanly with zero stack usage.
    """
    fn_start = funcs["isMonitorEnabledCore"][0]
    answer_no = bytes.fromhex("e0031faac0035fd6")  # mov x0, xzr; ret
    head = bytes(data[fn_start : fn_start + 8])
    if head != answer_no and head[:4] != bytes.fromhex("900b40f9"):  # ldr x16, [x28, #0x10]
        raise RuntimeError("agent_monitoring.isMonitorEnabled no longer opens with its stack check")
    return (
        PatchSite(
            domain="tool-monitors",
            name="agent_monitoring.isMonitorEnabled -> false (disable embedded and Mendel pre-tool monitors)",
            va=VM_BASE + fn_start,
            offset=fn_start,
            original=_recoverable(data, fn_start, answer_no),
            patched=answer_no,
        ),
    )


def _resolve_work_efficiently_sites(
    data: bytes | bytearray, funcs: dict[str, tuple[int, int]]
) -> tuple[PatchSite, ...]:
    """Suppress `<work_efficiently>` prompt section in all auth modes and verify the deprecated reminder hook stays empty.

    1. `mixins.(*WorkEfficientlySection).ShouldInclude` returns `false` (`mov x0, xzr; ret`),
       so the 949-char Go-generated `<work_efficiently>` section is never injected even when OAuth
       Mendel flags or `AGY_CLI_WORK_EFFICIENTLY` enable it.
    2. `work_efficiently_reminder` is wired to `prehooks.deprecatedEmptyHook.func1`; verify both
       its registration in `prehooks.init` and its empty `(nil, nil)` return so a revival fails loudly.
    """
    word = lambda o: struct.unpack_from("<I", data, o)[0]

    si_start, si_end = funcs["workEfficientlyShouldInclude"]
    if si_end - si_start < 8:
        raise RuntimeError("WorkEfficientlySection.ShouldInclude is smaller than 8 bytes")
    si_stock = bytes.fromhex("e00340b2c0035fd6")  # orr x0, xzr, #0x1; ret
    si_patched = bytes.fromhex("e0031faac0035fd6")  # mov x0, xzr; ret
    si_head = bytes(data[si_start : si_start + 8])
    if si_head not in (si_stock, si_patched):
        raise RuntimeError(
            f"WorkEfficientlySection.ShouldInclude unexpected entry bytes: {si_head.hex()}"
        )

    si_site = PatchSite(
        domain="work-efficiently",
        name="mixins.(*WorkEfficientlySection).ShouldInclude -> false (omit <work_efficiently> in all auth modes)",
        va=VM_BASE + si_start,
        offset=si_start,
        original=si_stock,
        patched=si_patched,
    )

    init_bounds = funcs["prehooksInit"]
    dep_bounds = funcs["prehooksDeprecatedEmptyHook"]
    hook_name = b"work_efficiently_reminder"
    dep_va = VM_BASE + dep_bounds[0]
    bound = [
        o
        for o in range(init_bounds[0], init_bounds[1] - 28, 4)
        if _adrp_add_at(data, o, 3) == dep_va
        and (nva := _adrp_add_at(data, o + 8, 4)) is not None
        and 0 <= nva - VM_BASE <= len(data) - len(hook_name)
        and bytes(data[nva - VM_BASE : nva - VM_BASE + len(hook_name)]) == hook_name
        and word(o + 16) == 0xA9001003  # stp x3, x4, [x0]
        and word(o + 20) == (0xD2800003 | (len(hook_name) << 5))  # mov x3, #25
        and word(o + 24) == 0xF9000803  # str x3, [x0, #0x10]
    ]
    nil_ret = bytes.fromhex("e0031faae1031faae2031faa")  # mov x0,xzr; mov x1,xzr; mov x2,xzr
    dep_rets = [o for o in range(dep_bounds[0], dep_bounds[1], 4) if word(o) == 0xD65F03C0]
    dep_ret_ok = bool(dep_rets) and all(
        o >= dep_bounds[0] + 20
        and bytes(data[o - 20 : o - 8]) == nil_ret
        and word(o - 8) == 0xF85F83FD  # ldur x29, [sp, #-8]
        and (word(o - 4) & 0xFFE00FFF) == 0xF84007FE  # ldr x30, [sp], #frame
        for o in dep_rets
    )
    if len(bound) != 1 or not dep_ret_ok:
        raise RuntimeError(
            f"work-efficiently: deprecatedEmptyHook verification failed (bound={len(bound)}, ret_ok={dep_ret_ok})"
        )
    return (si_site,)


def _resolve_subagent_model_sites(
    data: bytes | bytearray, funcs: dict[str, tuple[int, int]]
) -> tuple[PatchSite, ...]:
    """Unlock explicit dropdown model IDs for `invoke_subagent` and `run_workflow` under OAuth.

    In `cortex.(*CascadeManager).populatePlatformModels`, upstream checks the experiment flag
    `"enable-subagent-dropdown-models"` via `runtime.mapaccess2_faststr`: when true, it passes
    the full `*FetchAvailableModelsResponse` (`[sp, #0x50]`) to `SubagentModelsFromAvailableModels`;
    when false, it constructs a stripped struct carrying only `TieredModelIds` (`flash_lite`/`flash`/`pro`).
    Replacing the `tbz w1, #0, false_branch` right after `mapaccess2_faststr` with an unconditional
    `b true_branch` keeps both stock call PCs intact (§5.5) and unlocks every available model ID
    (such as `gemini-4-neon-xhigh`) in `SubagentModelOptions`.
    """
    word = lambda o: struct.unpack_from("<I", data, o)[0]
    pm = funcs["populatePlatformModels"]
    map_fn = funcs["mapaccess2Faststr"][0]
    sub_fn = funcs["subagentModelsFromAvailableLower"][0]
    flag = b"enable-subagent-dropdown-models"

    flag_calls: list[int] = []
    for call_off in _calls_to(data, pm, map_fn):
        if call_off < pm[0] + 12:
            continue
        va = _adrp_add_at(data, call_off - 12, 2)
        if (
            va is not None
            and 0 <= va - VM_BASE <= len(data) - len(flag)
            and bytes(data[va - VM_BASE : va - VM_BASE + len(flag)]) == flag
            and word(call_off - 4) == 0xB24013E3  # orr x3, xzr, #0x1f (len == 31)
        ):
            flag_calls.append(call_off)
    if len(flag_calls) != 1:
        raise RuntimeError(
            f"populatePlatformModels: expected 1 `enable-subagent-dropdown-models` lookup, found {len(flag_calls)}"
        )

    gate_off = flag_calls[0] + 4
    sub_calls = [c for c in _calls_to(data, pm, sub_fn) if c > gate_off]
    if len(sub_calls) != 2:
        raise RuntimeError(
            f"populatePlatformModels: expected 2 subagentModelsFromAvailableModels calls after flag lookup, found {len(sub_calls)}"
        )

    resp_load = _sp_slot(word(sub_calls[0] - 12), 0xF94003E0)
    if _adrp_add_at(data, sub_calls[0] - 8, 1) is None or resp_load is None or resp_load[0] != 0:
        raise RuntimeError("populatePlatformModels: true branch no longer loads `*FetchAvailableModelsResponse` into x0")
    true_target = sub_calls[0] - 12
    if word(sub_calls[0] + 4) >> 26 != 0x05:  # b merge
        raise RuntimeError("populatePlatformModels: true branch no longer jumps to merge after call")
    false_target = sub_calls[0] + 8

    gate_patched = encode_b(VM_BASE + gate_off, VM_BASE + true_target)
    w_gate = word(gate_off)
    if bytes(data[gate_off : gate_off + 4]) != gate_patched:
        set_zero = true_target - 8
        if (
            (w_gate & 0xFFF8001F) != 0x36000001
            or branch_target(w_gate, gate_off) != set_zero
            or word(set_zero) != 0xAA1F03E2
            or (word(set_zero + 4) & 0xFFF8001F) != 0x36000002
            or branch_target(word(set_zero + 4), set_zero + 4) != false_target
        ):
            raise RuntimeError(
                f"populatePlatformModels: unexpected dropdown gate around {hex(VM_BASE + gate_off)} ({hex(w_gate)})"
            )

    return (
        PatchSite(
            domain="subagent-models",
            name='cortex.(*CascadeManager).populatePlatformModels -> bypass "enable-subagent-dropdown-models" gate (unlock explicit subagent models)',
            va=VM_BASE + gate_off,
            offset=gate_off,
            original=_recoverable(data, gate_off, gate_patched),
            patched=gate_patched,
        ),
    )


def _resolve_prompt_template_sites(data: bytes | bytearray, version: str, strict: bool) -> tuple[PatchSite, ...]:
    """Templates that templates/v<version>/system_prompts/ changes from stock (see prompt_templates.py)."""
    return tuple(
        PatchSite(
            "prompt",
            f"{o.action} system_prompts/{o.name}",
            VM_BASE + o.slot.offset,
            o.slot.offset,
            o.original,
            o.patched,
        )
        for o in prompt_templates.resolve_overrides(data, version, strict)
    )
