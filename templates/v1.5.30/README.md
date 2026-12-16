# agy v1.5.30 upgrade notes

The macOS arm64 build resolves **170 sites in 22 groups**. The twelve new entries in
[site_shapes.json](../../site_shapes.json) cover three checkpoint edits, five relocated
tool markers, the keepalive helper region and the three `task-log-io` sites. The stock binary is 278,092,704 bytes and
has SHA-256 `7cd27f5a70f4ac8987f71f63bd46cea9be4eb02eb7782495dce665c7b37adc11`.

## Changes since v1.5.28

- **Context reporting.** The usage divider now shows a percentage. The CLI bases
  `/context` and the status line percentages on the effective compaction limit while
  retaining raw model capacity in `context_window_size`. The custom bar uses the same
  limit with the actual API input and cache reads when available. Its percentage can
  differ from the CLI's local token estimate.
- **Permissions and customizations.** ACP reads saved permission rules. A successful
  `PreToolUse` hook that omits `decision` falls through to normal permission checks.
  Built-in skills no longer consume the 20,000-token user customization budget.
  Browser MCP calls and shell permission matching have stricter policy checks.
- **Daily use.** Version 1.5.29 added `f:` and `-f:` filters to `/diff` and a `c`
  shortcut for copying a focused prompt in full-screen transcript mode. Version 1.5.30
  keeps draft dictation when a stalled stream times out and skips archived conversations
  in `/resume` and `--continue`. Run `agy changelog` for the full upstream notes.

## Patch behavior

- **Checkpoint merge (#7b).** Both backend configuration and the displayed limit now
  use `applyCheckpointExperimentOverride`. The disabled path shares the stock error
  return. The duplicate return block clears only the non-nil experiment's
  `MaxTokenLimit` at offset 12 before `MergeConfigsDedup`. Error reporting keeps its
  original call site. The resolver verifies the getter, merge setup, branches and
  return blocks. Direct ARM64 branches outside their signed range fail during assembly.
- **Selection (#14).** Upstream copies `Selection` into `VimVisualSelection`. The
  resolver identifies `render.Styles.Selection` from Go type metadata, keeping reverse
  highlighting independent of the distance to the final struct copy.
- **Keepalive.** Upstream moved the trajectory and ping request logic back into
  `beforeRequest`. The existing inline resolver handles the model guard and the four
  map deletion exits in `ping`. The only external call to `trimLastBlock` is skipped
  before reusing 516 bytes for telemetry. Custom gateway models skip idle touches.
- **Wrapper.** Inline settings and explicit model flags now agree on gateway model IDs.
  An explicit `--model` wins. The wrapper exports a configured model list, preserves
  prompt text and passes an explicit `off` window through to the native parser.
  The patched binary still defaults to `512K` with no override.
- **Task log I/O (`task-log-io`, 3 sites).** In OneHarness background commands
  (`tools.(*runningCommand).waitInBackground` and `.func1`), the periodic flush ticker is
  widened from 1s (`0x3b9aca00`) to 4s (`0xee6b2800`) without altering the adjacent `1e9`
  multiplier for `NotificationTimeoutSeconds` or immediate flushes on start, completion and
  cancellation. `waitInBackground.func1` keeps its stock Go call-site PC and branches to an
  8-byte trampoline in the non-`pclntab` Go linker alignment fill `[moduledata.maxpc,
  moduledata.etext)` (`0x1043f28f4`) that loads `x2 = 0x40000` (256 KiB) and tail-jumps to
  native `handlers.truncateTaskLogOutput`. Shared `(*taskImpl).LogProgress` and final full
  command outputs (`steps/<n>/output.txt`) are untouched.
- **Prompt.** All 16 embedded templates match v1.5.28 byte for byte. The five local
  overrides pass stock digest checks. In a clean profile the system instruction
  shrinks from 13,562 to 6,363 characters with all 15 tool schemas unchanged.

## Verification

The loopback rehearsal compared stock and patched requests, terminal screens, live
thought folding, theme changes, session IDs and keepalive telemetry. With 10.7k estimated
tokens, the context panel correctly moved from 1.0% of raw capacity to 2.1% of 512K.
Separate probes covered percentage overrides, model defaults, disabled keepalive,
custom gateway IDs, a two-turn ACP session at medium and high effort, and isolated
stock-vs-patched `task-log-io` loopback runs (2 MiB burst + continuous trickle, 4 KiB
untruncated output, multibyte/invalid UTF-8 boundary truncation, `NotificationTimeoutSeconds=3`,
`steps/<n>/output.txt` head/tail integrity, and `manage_task` `kill` cancellation).

For a stock restore use `python3 patch_agy.py --revert` with
`~/.local/bin/agy-bin.v1.5.30.orig` present. This restores v1.5.30 without patches.
