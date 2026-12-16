# agy v1.5.31 upgrade notes

The macOS arm64 build resolves **169 sites in 21 groups**. Six new entries in
[site_shapes.json](../../site_shapes.json) cover the five shared executable leaf slots
relocated into dead `halloween.renderLogoWith` and the early return in `halloween.init.1`,
and the three retired `task-log-io` entries were removed. The stock binary is 285,299,280
bytes and has SHA-256 `e130e3cffb6889ae5ecde7e156f88d1cad228d453c9ee1992970f64865998dd8`.

## Changes since v1.5.30

- **Incremental background task logs.** Upstream replaced the per-second full-file rewrite
  in `waitInBackground.func1` with `(*taskLogWriter).flush`, which appends only new complete
  UTF-8 output incrementally and backs off on persistent write errors. Upstream also skips
  no-op SQLite step saves and unchanged index writes during long sessions.
- **Models, ACP and swarms.** `agy acp` adds `/usage`. `/model`, `--model <model>` and
  `agy acp` now use each model family's server-configured default reasoning effort instead of
  falling back to `medium`. `/swarm` `model` updates can target `all` workers or a numbered
  group prefix and revive stopped workers directly onto the new model.
- **Security and daily fixes.** Unsandboxed shell commands no longer launch the local plugin
  credential proxy when no credential rule applies. Custom `statusLine` commands trim CRLF
  cleanly. Run `agy changelog` for the full upstream notes.

## Patch behavior

- **Retired `task-log-io`.** Removed the 3-site group (`waitInBackground`,
  `waitInBackground.func1` and its Go-end trampoline) because upstream fixed the quadratic
  SSD rewrite in `(*taskLogWriter).flush`.
- **Shared executable leaf cave (`agy_patch/caves.py`).** `__TEXT` grew past 190 MiB in
  v1.5.31, pushing the `__TEXT` tail fill to 128.07 MiB from `chroma/v2/quick.Highlight`
  (past ARM64's 128 MiB direct `b`/`bl` limit) and leaving the remaining tail-cave callers
  with 0.11 to 4.11 MiB of margin. All five pure zero-call leaf regions (`context-window`
  #7e, `code-theme` #58b, `spinner` #49h and #49k, and `pending-line` #50i, 960 bytes total)
  now live in dead `halloween.renderLogoWith` (2,128 bytes inside `__text`, 2 to 6 MiB from
  every caller). The `spinner` group also neutralizes `halloween.init.1` (`ret` at entry so
  `"halloween"` is never registered in `logo.registry`) and sets
  `abi.FuncFlagAsm | abi.FuncFlagTopFrame` (`0x05`) on `halloween.renderLogoWith`'s
  `_func.flag` in `__lrodata_gopcln` after verifying both `runtime.isAsyncSafePoint`
  (`+0x29` bit 2) and `runtime.(*unwinder).resolveInternal` (`+0x29` bit 0), preventing both
  `SIGURG` async preemption and `SIGPROF` stack unwinding from walking stale frames inside
  the cave.
- **Checkpoint 256K ceiling (#7a).** `utils.GetCheckpointConfig` shifted the threshold stack
  slot from `[sp, #0x54]` to `[sp, #0x60]`. Site 7a now anchors directly on the 24-byte
  `0x3e800` clamp bracketed by masked `ldr w3, [sp, #imm]` and `str w3, [sp, #imm]`
  instructions instead of a hard-coded frame offset.
- **Spinner frame slice (#49c).** Go's linker packed the eight braille frame literals in
  reverse order inside `__rodata`, while the `__data` backing array kept the original
  animation order. The resolver now matches the eight `(ptr, 4)` slice elements directly
  regardless of `__rodata` string packing order.
- **Prompt.** All 16 embedded templates match v1.5.30 byte for byte. Upstream expanded the
  stock `antigravity-guide` skill description (+76 chars, dropped by our `skills.tmpl`
  override) and the `swarm` tool description (+94 chars). In a clean profile the five
  overrides cut the system instruction from 13,638 to 6,363 characters with all 15 tool
  schemas unchanged.

## Verification

- `python3 probe_agy.py doctor -v`: passed with 169 sites (5 prompt), 155 code shapes and
  21/21 groups on the installed binary.
- `python3 -m unittest discover -s tests -v`: 19/19 passed, including new offline tests for
  the `halloween.renderLogoWith` cave layout and `_pclntab_func_flag_offset` ABI guard.
- `python3 probe_agy.py rehearse --stock releases/1.5.31/unpacked/antigravity`: all 11 built-in
  picker IDs matched stock wire requests, 7 of 8 TUI screens matched patched v1.5.30 byte for
  byte (the `thinking` screen differed only in its random turn verb), and the live probe
  confirmed `SessionId` retention, keepalive registration (`state=1, left=12`), 512K
  auto-compaction, DEC 2031 light/dark switching (`237 -> 254` plus light code highlighting)
  and orthogonal `/thinking off|on`.

For a stock restore use `python3 patch_agy.py --revert` with
`~/.local/bin/agy-bin.v1.5.31.orig` present. This restores v1.5.31 without patches.
