# agy v1.6.4 upgrade notes

The macOS arm64 build resolves **176 sites in 22 groups** (162 code shapes recorded in
[site_shapes.json](../../site_shapes.json)). The stock binary is 315,470,000 bytes and has SHA-256
`13582618a5470511c1fdecfb77f725757076785defb807e6803a06413e43f926`.

## Changes since v1.6.2

- **Multi-agent worktree, `/swarm`, and MCP resilience.** Upstream fixes Git worktree creation
  with untracked nested repositories (v1.6.3), custom `diff.*` or `apply.whitespace` configs, and
  partial cleanup on failure. `/fork` stops copying parent `/swarm` rosters, corrupted local
  rosters no longer block turns, malformed MCP tool schemas disable only the broken tool instead
  of failing the first Gemini request, and `call_mcp_tool` stops forwarding undeclared
  `toolSummary` fields.
- **Audio token estimation and customization budget.** `read_file` estimates audio at audio token
  rates using real WAV and FLAC durations and clamps out-of-range media windows instead of
  breaking later turns. Customization 20K-token truncation now evicts skill, workflow, and
  subagent summaries before MCP tools in the same scope.
- **Status line `model.id`, headless session isolation, and built-in terminal title.** Status line
  and title JSON now reports the model's ID in `model.id` (display labels stay in
  `model.display_name`). New `-p` / `stream-json` runs are excluded from `@conversation:`,
  `agy acp` `session/list`, conversation search, and Remote Control until resumed interactively.
  Run `agy changelog` for the full v1.6.3 and v1.6.4 notes.

## Patch behavior

- **Per-conversation `KeepAliveSession` (`cache-keepalive`, 20 sites, `agy_patch/keepalive.py`,
  `agy_patch/symbols.py`, `agy_patch/registry.py`).** Upstream refactored the singleton
  `modelapiccpa.(*keepAlives)` map into per-conversation `(*KeepAliveSession)` instances wrapped
  via `language_server.newConversationKeepAliveWrapper` (`startRequest`, `scheduleNextPingLocked`,
  `ping`, `stopLocked`). The legacy `(*keepAlives).*` path and pre-v1.6.4 compatibility branches
  were removed so resolvers target only v1.6.4.
  - `modelapiccpa.(*Client).Generate` routes nil `FeatureProvider` (local gateway sessions) into
    the `KeepAliveSession` check and `keepAlivePings`, guarding both post-call `fp.GetBool`
    queries (`claude-keepalive-stop-on-close` and `split-claude-system-prompt`) with 16-byte leaf
    trampolines in `trimLastBlock` so every `blr x3` stays at its stock PC.
  - `modelapiccpa.keepAliveTrajectoryID` skips all subagents (`parent_cascade_id != ""`, including
    `"worker"` subagents), and `(*KeepAliveSession).startRequest` routes custom gateway
    placeholder models into its `shouldStop = 1` -> `stopLocked()` branch while NOPing
    `bl trimLastBlock`.
  - Telemetry keys `g_hash[+0]` on a 32-bit fold of the `*KeepAliveSession` pointer (`s`),
    latching only on live `scheduleNextPingLocked` with `pingsSent == 0`, publishing the 4
    `ping` `stopLocked` exits (1 exhausted, 3 failed), and clearing on both hit and miss exits of
    `stopLocked`.
- **Thought grouping (`thought-grouping`, `agy_patch/thoughts.py`).** Upstream's v1.6.3
  transcript reply-merging fix changed `store.findLastToolGroupAbsIdx` to reload the
  `CortexStep.Step` interface (`ldp x1, x13, [x12, #0x58]; cmp x1, x16`) after the
  `verbosity == "high"` check instead of loading directly from an asserted pointer. The resolver
  matches that reloaded interface check while rejecting the second `high` check's zero-offset
  struct copy.
- **Prompt.** All 16 embedded templates are byte-identical to v1.6.2, so all five overrides carry
  over unchanged in `templates/v1.6.4/`. In the rendered stock prompt, only the built-in
  `antigravity-guide` skill description changed (+19 characters adding `"Helium"` and `"Argon"`),
  which our `skills.tmpl` drops. All 18 tool schemas are unchanged.
- **Status line (`statusline.sh`).** `_agy_format_model_label` already reads both `model.id` and
  `model.display_name` with `model.effort` fallback, so v1.6.4's real `model.id` payload renders
  identically (`Ne-xhigh`, `He-xhigh`, `6.3-astra-xhigh`).

## Verification

- `python3 -m unittest discover -s tests -v`: passed (including v1.6.4 status-line windows and
  real `model.id` payloads).
- `python3 probe_agy.py doctor -v`: 176 sites (5 prompt), 162 code shapes, 22/22 groups.
- `python3 probe_agy.py rehearse --stock <v1.6.4>`: all 15 picker IDs sent matching wire
  requests on stock and patched v1.6.4. Seven of eight TUI screens matched patched v1.6.2
  identically, with the remaining screen differing only by the random turn verb. The live probe
  verified native `models/gemini-helium`, `SessionId`, keepalive registration
  (`state=1, left=12`), live `/context` switching (`512K -> 700K -> 375K -> 256K`), DEC 2031
  theme switching (`237 -> 254` plus light code theme), and `/thinking off|on` orthogonality.
  Separate gateway PTY checks confirmed `AGY_CACHE_MAX_TOUCHES=0` and custom placeholder models
  (`gpt-6.3-astra(xhigh)`) skip keepalive registration cleanly.

For a stock restore use `python3 patch_agy.py --revert` with
`~/.local/bin/agy-bin.v1.6.4.orig` present. This restores v1.6.4 without patches.
