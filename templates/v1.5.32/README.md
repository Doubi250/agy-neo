# agy v1.5.32 upgrade notes

The macOS arm64 build resolves **169 sites in 21 groups**. Four new entries in
[site_shapes.json](../../site_shapes.json) record the reviewed stock shapes for the
extracted `render.userPromptSeparator` call and epilogue skip in `render.renderUserPrompt`,
and for the register-shifted `themeGen` loads in `render.newMarkdownInputs` and
`render.(*markdownCache).render`. The stock binary is 287,480,832 bytes and has SHA-256
`1eb7aa7b5e2129b4a4996fef0f45466c6e371a3745833c6e1a222c8116b4c2c5`.

## Changes since v1.5.31

- **ACP auto-compaction and Markdown tables.** `agy acp` now resolves
  `AGY_CLI_AUTO_COMPACT_OVERRIDE` per session against the active model's context window.
  Streaming Markdown tables now size columns from completed rows with hysteresis, adding a
  boolean field to `markdownInputs`.
- **Media, logs, and persistence.** Saved user media is stored as artifacts and resolved
  newest-first within the 24 MiB request budget instead of staying inline in history.
  `run_command` streaming defers buffer-to-string copies until each throttled flush, and
  conversation summaries load from SQLite at startup and checkpoint the legacy file
  periodically instead of every second.
- **Governance, TUI, and daily fixes.** Added local MDM `admin_settings.json` governance
  controls, removed the bundled self-signed localhost TLS listener, fixed `settings.json`
  and `keybindings.json` saves through symlinks, and updated `Esc` to exit `!` shell mode
  or focused items before interrupting a running turn. Run `agy changelog` for the full
  upstream notes.

## Patch behavior

- **User-input 64K clamp (#7d, `agy_patch/cortex.py`).** In
  `DefaultSerializer.stepToMessage`, Go allocated separate registers for the step pointer
  and `step.Type` (`ldrsw x8, [x7, #8]` instead of `ldrsw xR, [xR, #8]`). The resolver now
  allows distinct source and destination registers and verifies the full `STEP_TYPE_USER_INPUT`
  / `STEP_TYPE_SYSTEM_MESSAGE` zero-limit branch target (`mov xLimit, xzr; b; mov xLimit,
  xDefault; cmp xLimit, #0`).
- **User prompt bar (#22, #24, #25, `agy_patch/tui_styles.py`).** Upstream extracted
  separator rendering into `render.userPromptSeparator(termWidth, styles)`, growing
  `render.renderUserPrompt`'s stack frame to `0x116b0` (`Styles` at `sp + 0x116b8`) to pass
  `styles` by value. Site #24 replaces the 72-byte `Styles` copy, `bl userPromptSeparator`,
  and `rule` spill sequence (verified in `pclntab` to have an empty locals pointer map until
  `bl strings.Split`) with the adaptive
  `bar-color` init, 2-instruction `add x4, sp, #0x116b8`, `UserMsg` width/props setup,
  `stur xzr` zeroing of both `rule.ptr` and `rule.len` relative to `x4`, a jump to the
  `termWidth <= 2` test, and the 16-byte chevron/`\n\n\n` literal pool. Site #22 now accepts
  both 1- and 2-instruction `x27` slice-slot adds, and Site #25 adapts to the 2-instruction
  `rule.len` load before `concatstring3`.
- **Adaptive Markdown cache polarity (#58e, #58f, `agy_patch/tui_styles.py`).** The extra
  boolean field in `markdownInputs` shifted the `themeGen` registers in
  `render.newMarkdownInputs` (`x9` to `x10`, scratch `x10` to `x11`) and
  `render.(*markdownCache).render` (`x14`/`x15` to `x15`/`x16`, after `blr` with `x12`
  scratch). Both resolvers and their `halloween.renderLogoWith` leaves now encode the
  detected registers dynamically while keeping v1.5.31 compatibility.
- **Prompt.** All 16 embedded templates, the rendered clean-profile system instruction
  (13,638 to 6,363 characters), and all 15 tool schemas match v1.5.31 byte for byte.

## Verification

- `python3 probe_agy.py doctor -v`: passed with 169 sites (5 prompt), 155 code shapes, and
  21/21 groups on the installed binary.
- `python3 -m unittest discover -s tests -v`: 19/19 passed (including v1.5.32 style layout
  and statusline coverage).
- `python3 probe_agy.py rehearse --stock ...`: all 11 built-in picker IDs matched stock wire
  requests, 7 of 8 TUI screens matched patched v1.5.31 byte for byte (the `thinking` screen
  differed only in its random turn verb), and the live probe confirmed `SessionId` retention,
  keepalive registration (`state=1, left=12`), 512K auto-compaction, DEC 2031 light/dark
  switching (`237 -> 254` plus light code highlighting), and orthogonal `/thinking off|on`.

For a stock restore use `python3 patch_agy.py --revert` with
`~/.local/bin/agy-bin.v1.5.32.orig` present. This restores v1.5.32 without patches.
