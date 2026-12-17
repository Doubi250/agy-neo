# agy v1.6.0 upgrade notes

The macOS arm64 build resolves **169 sites in 21 groups**. One new entry in
[site_shapes.json](../../site_shapes.json) (`dce059918af04b72`) records the reviewed stock
shape for the 88-byte ticker handler in `store.(*Manager).userInputLoop`. The stock binary is
297,814,368 bytes and has SHA-256
`9889c696113f356c7e76061a569c38a992d375c55b611a27b4081a3f8ca74a4f`.

## Changes since v1.5.32

- **Agent View, shared server, and local Web UI.** `agy agentview` (or `Alt+[` in an
  interactive session) opens a full-screen split conversation list beside the live conversation
  pane. `agy server` and `/detach` let terminals share an opt-in local CLI server (`Shared
  Server` defaults to `off`), and `--hub` / `--hub-port` (default `4400`) are now public CLI
  flags serving the embedded Web UI locally.
- **Custom themes and subagent defaults.** User-defined color schemes load from
  `~/.gemini/antigravity-cli/themes/` (Base16/Base24 YAML, Ghostty, Windows Terminal JSON,
  iTerm2 `.itermcolors`, and adaptive native JSON) through `/theme`. Subagents, hidden
  `run_workflow` workers, and subagent `/btw` side questions now run non-interactively by
  default, omitting `ask_question` and `update_steps` unless configured.
- **Auto mode, OAuth, and reliability.** Consumer Auto mode approves read-only non-destructive
  MCP tools and skips redundant safety-gate calls when existing permissions decide the outcome,
  initial hook discovery moved off the synchronous startup path, and MCP tool ordering,
  credential sandboxing, and `/swarm` worker recovery were tightened. Run `agy changelog` for
  the full upstream notes.

## Patch behavior

- **Pending-line frame and active budgets (#49h, #50e–#50g, #50i, `agy_patch/pending.py`).**
  Upstream added an idle-state (`w6 == 0`) left-hand warning banner at the head of
  `model.(*ConversationModel).pendingLineLayout` ahead of `bl activityCandidate`, growing the
  stack frame from `0x1e0` to `0x710`. Because `[sp, #0x718]` exceeds ARM64 `STP`'s `+0x1f8`
  signed immediate limit, Go spills the receiver with `str x0, [sp, #0x718]` instead of
  `stp x0, x1, [sp, #0x1e8]`. `_receiver_spill` now matches either instruction at `frame + 8`,
  and `_resolve_elapsed_sites` scopes the two `width - 3` truncation budgets to
  `(ac_call, pv[1])` so the idle warning path keeps its own widths untouched.
- **Idle statusline ticker gate (#15, `agy_patch/tui_styles.py`).** In
  `store.(*Manager).userInputLoop`, the 500ms ticker handler and its adjacent twin grew
  together from 56 bytes to 88 bytes (22 identical instructions). `_resolve_site_15_ticker_gate`
  now derives the full handler length from the twin's loop-back branch and verifies twin
  equivalence and interior unreachability across all 88 bytes before writing the 56-byte gate.
- **Launcher `--hub` routing (`hub-wrapper.sh`).** Now that `agy --hub` is a public CLI mode,
  `hub-wrapper.sh` defaults `agy --hub` to Google sign-in like plain `agy` and routes `--hub`
  through CLIProxyAPI only when `AGY_LOCAL_GATEWAY=on`, `ANTIGRAVITY_VSCODE_HOST=1`, or
  `--settings '{"modelProvider":"gemini"}'` is active (while honoring `AGY_LOCAL_GATEWAY=off`).
- **Prompt.** All 16 embedded templates and all 15 clean-profile tool schemas match v1.5.32
  byte for byte. Upstream added `" or `<automation-card>` tags"` to Go-generated
  `<cli_overrides>`, taking the clean-profile system instruction from 13,666 to 6,391
  characters.

## Verification

- `python3 probe_agy.py doctor -v`: passed with 169 sites (5 prompt), 155 code shapes, and
  21/21 groups on the installed binary.
- `python3 -m unittest discover -s tests -v`: 20/20 passed (including v1.6.0 style layout,
  statusline context usage, and `--hub` gateway policy coverage).
- `python3 probe_agy.py rehearse --stock ...` and `python3 probe_agy.py live`: all 11 built-in
  picker IDs matched stock wire requests, 7 of 8 TUI screens matched patched v1.5.32 byte for
  byte (the `thinking` screen differed only in its random turn verb), and the live probe
  confirmed `SessionId` retention, keepalive registration (`state=1, left=12`), 512K
  auto-compaction, DEC 2031 light/dark switching (`237 -> 254` plus light code highlighting),
  and orthogonal `/thinking off|on`.

For a stock restore use `python3 patch_agy.py --revert` with
`~/.local/bin/agy-bin.v1.6.0.orig` present. This restores v1.6.0 without patches.
