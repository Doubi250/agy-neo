# agy v1.6.2 upgrade notes

The macOS arm64 build resolves **176 sites in 23 groups** (`helium-gateway` retired at 0 sites,
162 code shapes recorded in [site_shapes.json](../../site_shapes.json), including 2 new shapes for
`render.newMarkdownInputs` and `render.(*markdownCache).render`). The stock binary is 313,292,080
bytes and has SHA-256 `9c31842f91de3cdf2ea6569debb2d22784ba75cefe0d7fc010c1153be94e2acd`.

## Changes since v1.6.1

- **Parallel tool batching and larger media budget.** Agents now execute up to 16 consecutive
  parallel-safe tool calls in one turn instead of serially, and Gemini sessions on personal Google
  Accounts hold up to 64 MiB of encoded media (up from 24 MiB) before replacing older items with
  text descriptions.
- **Native Gemini Helium model definitions and subagent picker models.** Upstream added
  `defaultmodels.GeminiHelium` and `geminimodels` wire mappings for `gemini-helium-{low,medium,high,xhigh}`
  and enabled subagent dropdown models on personal Google Accounts using Gemini models.
- **Remote rewind, plugin hook review, and compaction reminders.** Remote-agent sessions gain
  `/rewind` (`/undo`) and double-`Esc`, `/plugin` displays hook commands before install or enable,
  and context compaction now lists previously read skills so the model re-reads them in long
  sessions. Run `agy changelog` for the full upstream notes.

## Patch behavior

- **Auto-retired `helium-gateway` (31 -> 0 sites, `agy_patch/helium.py`, `agy_patch/registry.py`,
  `agy_patch/doctor.py`).** Stock v1.6.2 ships `defaultmodels.GeminiHelium` (enums `0x61b`..`0x61e`),
  registers `gemini-helium-{low,medium,high,xhigh}` in `defaultmodels.init`, and maps all four to
  wire model `gemini-helium` in `geminimodels.map.init.0`. Local gateway sessions resolve Gemini
  Helium natively, so `helium-gateway` retires cleanly with 0 sites and `doctor` marks retirable
  groups as retired instead of flagging a review warning. Because `geminimodels.Catalog` (direct
  `GEMINI_API_KEY` mode) still omits Helium, `probe_agy.py wire` probes Helium over the gateway
  protocol.
- **Background auto-update check (`auto-update`, `agy_patch/cortex.py`).** Upstream switched
  `updater.triggerUpdateShared` from `os.Getenv` to `env.IsOnOrDefault("AGY_CLI_DISABLE_AUTO_UPDATE", false)`
  so `1` and `on` also disable updates. The resolver now supports both `env.IsOnOrDefault`
  (`v1.6.2+`) and `os.Getenv` (`<= v1.6.1`), keeping the same 4-byte branch to the disabled exit.
- **Deprecated reminder hook (`work-efficiently`, 2 -> 1 site, `agy_patch/cortex.py`).** Upstream
  removed `prehooks.newWorkEfficientlyReminderHook` and bound `"work_efficiently_reminder"` to
  `prehooks.deprecatedEmptyHook.func1`, which returns `(nil, nil)`. When the hook symbol is absent,
  the resolver verifies both the registration target in `prehooks.init` and the `(nil, nil)` return
  in `deprecatedEmptyHook.func1` so a future rename fails closed. `mixins.(*WorkEfficientlySection).ShouldInclude`
  stays patched to `false`, suppressing the 525-char `<work_efficiently>` section that stock v1.6.2
  injects on Gemini 4 Neon.
- **Markdown cache polarity shapes (`code-theme`, Sites #58e/#58f).** Upstream added a boolean
  field to `markdownInputs`, shifting `newMarkdownInputs` registers from `x10`/`x11` to `x11`/`x12`
  and `markdownCache.render` from `x15`/`x16` to `x16`/`x17`. Disassembly confirmed `x12` is dead
  at both hooks, and both new shapes were recorded in `site_shapes.json`.
- **Subagent dropdown models (`subagent-models`).** `populatePlatformModels` retains the same
  client-side `"enable-subagent-dropdown-models"` and Gemini-provider gate, so the 1-site bypass
  remains active across all account and model types.
- **Prompt.** `artifacts.tmpl`, `communication_style.tmpl`, and `guidelines.tmpl` added only
  Google-internal `LINT.IfChange`/`LINT.ThenChange` template comments with no rendered text change.
  All five overrides carry over with updated `stock_sha256` digests. Outside the templates, stock
  v1.6.2 switched the default `GEMINI_API_KEY` model to Gemini 4 Neon (High), shortened the
  `<mcp_servers>` intro by 61 characters, and added `"type": "object"` to `call_mcp_tool`'s
  `Arguments` schema (+18 characters).

## Verification

- `python3 -m unittest discover -s tests -v`: 21/21 passed (including `1.6.2` status-line windows
  and retirable-group handling in `doctor`).
- `python3 probe_agy.py doctor --stock <v1.6.2> -v`: 176 sites (5 prompt), 162 code shapes,
  23/23 groups (`helium-gateway` retired). Existing `v1.6.1` installs remain compatible (208 sites,
  193 code shapes, 23/23 groups).
- `python3 probe_agy.py rehearse --stock <v1.6.2>`: all 15 picker IDs (including all 4 Gemini
  Helium tiers over gateway) sent matching wire requests on both stock and patched v1.6.2. TUI
  screen diffs against patched v1.6.1 reflected only the random turn verb, the retired `GEMINI_API_KEY`
  Flash donor label, and the 20-token `<mcp_servers>` trim. The live probe verified native
  `models/gemini-helium`, `SessionId`, keepalive registration (`state=1, left=12`), live `/context`
  switching `512K -> 700K -> 375K -> 256K` propagating to status-line percentages, DEC 2031 theme
  switching (`237 -> 254` plus light code theme), and `/thinking off|on` orthogonality.

For a stock restore use `python3 patch_agy.py --revert` with
`~/.local/bin/agy-bin.v1.6.2.orig` present. This restores v1.6.2 without patches.
