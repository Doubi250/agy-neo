# `agy` v1.5.28 upgrade notes

All **164 sites across 21 groups** resolve, apply, and pass `probe_agy.py rehearse` (`wire`,
`screens`, and `live probe`). The clean stock backup is `~/.local/bin/agy-bin.v1.5.28.orig`, and
the 12 reviewed stock shapes are recorded in [`site_shapes.json`](../../site_shapes.json).

## Resolver updates

- **`context-window` (`Site #7d`, `agy_patch/cortex.py`)**: `DefaultSerializer.stepToMessage`
  allocates register `x7` instead of `x5` for the `STEP_TYPE_USER_INPUT` (`0xe`) check. The
  resolver now matches `ldrsw xR, [xR, #8]; cmp wR, #0xe; b.eq; cmp wR, #0x17` for any register
  `R`.
- **`palette-typography` (`Sites #12`–`#13`, `agy_patch/tui_styles.py`)**: Go eliminated the stack
  zero-loop in `types.init` and writes the `"terminal"` `SchemeColors` fields directly into the
  `runtime.mapassign` entry. The resolver anchors on `lipgloss.Color("8")` (`Border`) before the
  unique `"terminal"` map assignment, verifies that the adjacent `lipgloss.Color("12")` (`Accent`,
  `+0x20`) and `lipgloss.Color("4")` (`UserFg`, `+0x40`) spill slots feed `[x0, #0x20]` and
  `[x0, #0x40]`, and zeroes `(x0, x1)` in place before both the direct and GC write-barrier paths.
  `render.Styles` also inserts `EffortNone` at `+0x3f48` (`107 → 108` fields), leaving all earlier
  patched offsets (`UserMsg`, `ToolName`, `ToolArgs`) unchanged.
- **`spinner` (`Site #49h`, `agy_patch/pending.py`)**: `themerender.runningLightAt` (`992B → 832B`)
  drops its local `SchemeColors` copy and loads `DimFg` directly via `ldp x2, x3, [sp, #0x138]`.
  The resolver detects this 4-byte load and replaces it with a single branch to the stage-color
  leaf.
- **`subagent-models` (`agy_patch/cortex.py`, `agy_patch/symbols.py`, `agy_patch/registry.py`)**:
  Upstream unexported `SubagentModelsFromAvailableModels` to `subagentModelsFromAvailableModels`
  and added a provider-filter closure argument (`SubagentGeminiModelsFromAvailableModels.func1`).
  Both symbol names are tracked via `OPTIONAL_SYMBOLS` (`any_of`), and the gate branch jumps
  directly to the `ldr x0, [sp, #resp]; adrp+add x1, filterFn; bl` true path.
- **`cache-keepalive` (`agy_patch/keepalive.py`, `agy_patch/symbols.py`)**: Upstream refactored
  `modelapiccpa.(*keepAlives)` to support on-demand `PingPromptCache` RPCs (15-minute idle entry
  retention) and `InvalidatePromptCache`:
  - `(*Client).Generate` adds a `split-claude-system-prompt` flag lookup after `keepAlivePings`.
    The nil-`FeatureProvider` path now routes through a 24-byte leaf trampoline in `trimLastBlock`
    that zeroes `[sp, #fp_itab]`, `[sp, #fp_data]`, and `[sp, #credits]` before calling
    `keepAlivePings`, while a 7-instruction rewrite inserts `cbz x3` ahead of the `split-claude`
    dereference with `blr x3` kept at its exact stock PC.
  - Subagent filtering moved into `modelapiccpa.keepAliveTrajectoryID`, and `bl trimLastBlock`
    moved into `modelapiccpa.buildPingRequest`.
  - Because `beforeRequest` now registers `maxPings == 0` entries for manual RPC pings, the
    custom-gateway placeholder model and `maxPings <= 0` guard hooks `ldr x3, [sp, #req]` right
    after `keepAliveTrajectoryID` via a 44-byte leaf in `trimLastBlock` and routes blocked requests
    to `beforeRequest`'s `"checkpoint"` `stopLocked` exit.
  - `(*keepAlives).ping` now delegates its three failure/stale exits to `stopLocked` and its
    exhausted exit (`pingsLeft <= 0`) to `scheduleAfterStartLocked`; all four `ret` sites hook into
    the same telemetry stubs.

## Prompts and upstream changes

Fifteen of the 16 embedded templates are byte-identical to `v1.5.26`. Only
`system_prompts/slash_commands.tmpl` changed a single `LINT.ThenChange` comment path (`484B →
483B`), recorded in [prompt_overrides.json](./prompt_overrides.json). The stock rendered prompt
grew by 25 characters (`17,500 → 17,525` chars) for `(powered by Nano Banana)` in the
`image-generator` subagent description; all 18 tool schemas and 14 Gemini 4 picker IDs match
`v1.5.26`.

Upstream `1.5.27`–`1.5.28` changes include top-level `agy login`/`agy logout`, opt-in
`usageIndicators` in `/config`, `GOMAXPROCS=4` default cap, `statusLine`/`title` child-approval
and live title updates, `agy acp` multimodal input, per-turn fork, and auto-resume suppression
(interactive CLI `agy` still runs `InterruptedConversationIDs` under `postAuthInit`, so
`auto-resume` stays active), plus fixes for >64-step compaction stalls, altscreen quote-bar copy,
`ALL_PROXY` fallback, and atomic OAuth token storage.

To roll back, restore `~/.local/bin/agy-bin.v1.5.26.orig` over `~/.local/bin/agy-bin` and re-apply.
