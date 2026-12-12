# `agy` v1.5.29 upgrade notes (Windows x86-64)

Deterministically promoted from [`templates/v1.5.28/`](../v1.5.28/) after verifying that all 5
overridden stock templates (`artifacts.tmpl`, `communication_style.tmpl`, `guidelines.tmpl`,
`skills.tmpl`, `slash_commands.tmpl`) in the official Windows x64 `antigravity-cli` v1.5.29
(`1.5.29-4984632496750592`) binary have byte-identical SHA-256 digests to `v1.5.28`.

All **171 sites across 24 groups** (22 upstream-tracked groups + 2 Windows opt-outable groups
`keepalive-interval` and `prompt-pins`) resolve, apply, survive idempotent re-apply, pass
`probe_agy_win.py --wire` (live loopback `streamGenerateContent`), and revert byte-for-byte.

## Windows x86-64 resolver updates (v1.5.28 / v1.5.29)

- **`subagent-models` (`agy_patch_win/cortex.py`, `agy_patch_win/registry.py`)**: tracks both
  `SubagentModelsFromAvailableModels` and unexported `subagentModelsFromAvailableModels` via
  `any_of`, and supports the v1.5.28+ `mov rax, [rsp+disp]; lea rbx, [rip -> filterFn]; call`
  true-path shape.
- **`palette-typography` (`agy_patch_win/tui_styles.py`)**:
  - `types.init` (`Sites #12`–`#13`): added direct-`mapassign` fallback when Go eliminates the
    stack zero-loop, anchoring on `lipgloss.Color("8")` (`Border`) and verifying spill slots into
    `SchemeColors.{Accent,UserFg}`.
  - `resolveStyles` (`Site #14`): added RTTI `Styles.Selection` anchor fallback when the
    `"terminal"` literal branch is replaced by `pal.Bg == nil || pal.Bg == NoColor{}`.
  - `pinHeader` (`Site #31`): generalized `lea reg, [reg+reg-2]` matching across register
    allocations (`rcx`/`rdx` and `rdx`/`rsi`).
  - `SetTerminalBackground` (`Site #34`): accepts optional alignment NOPs between `mov rax, rcx`
    and `call Manager.notify`.
- **`spinner` & `pending-line` (`agy_patch_win/pending.py`)**:
  - `themerender.runningLightAt` (`Site #49h`): supports direct-load `test rcx, rcx; je +4; mov rcx, [rcx+8]`
    before `Style.set`.
  - `pendingDecoration` (`Site #49k`): allows alignment NOPs before `test rbx, rbx; jne`.
  - `pendingLineLayout` (`Site #50j`): matches any short `je <rel8>` into `cmp rdi, 3`.
- **`cache-keepalive` (`agy_patch_win/keepalive.py`)**:
  - `(*Client).Generate`: accepts both 6B (`jmp rel8`) and 9B (`jmp rel32`) nil-`FeatureProvider`
    paths, zeroes `[rsp+fp_itab]` / `[rsp+fp_data]` in `.ccpa_nil`, and adds a `.split_guard`
    trampoline in the `trimLastBlock` cave to skip `split-claude-system-prompt` when
    `FeatureProvider` is nil.
  - Note: Google reverted the v1.5.28 `PingPromptCache` (`keepAliveTrajectoryID` /
    `buildPingRequest` / `scheduleAfterStartLocked`) refactor in v1.5.29, so `beforeRequest`,
    `trimLastBlock`, and `ping` retain their direct shapes while keeping `split-claude-system-prompt`.
