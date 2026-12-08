# `agy` v1.5.26 upgrade notes

The Apple silicon release uses the same Go toolchain as v1.5.25. All **164 sites across 21 groups**
resolve and apply. The clean stock backup is `~/.local/bin/agy-bin.v1.5.26.orig`, and the new
`Site #15` stock shape is recorded in [`site_shapes.json`](../../site_shapes.json).

Upstream reworked `store.(*Manager).userInputLoop` (14,944 → 19,552 bytes) into a 17-case `select`
loop built around conversation fences, queued input, and backend-running tracking. Because the old
60-byte duplicate epilogue pattern no longer matches, `_resolve_site_15_ticker_gate` in
[`agy_patch/tui_styles.py`](../../agy_patch/tui_styles.py) traces the ticker directly from the binary:
prologue manager slot, `500ms` `time.NewTicker` slot, `Ticker.C` slot, `selectgo` case-array
slot and index, and dispatch targets for that index and its neighbor. That resolves the ticker to
Case 13, whose 56-byte handler matches Case 14 byte-for-byte outside its branch displacements. The
gate overwrites Case 13 (52 bytes plus one `NOP`) and falls through to Case 14, while recovering
original bytes from Case 14 whenever the binary is already patched.

When the loop wakes on the 500ms ticker and at least 15 seconds have passed since
`StatusLineRunner`'s last run, the gate calls `triggerStatusLineUpdate` so [`statusline.sh`](../../statusline.sh)
refreshes while the conversation is idle and keeps the cache countdown and keepalive telemetry
current. The 4m30s native keepalive touches themselves continue running in `cache-keepalive`.

All 16 embedded templates are identical to v1.5.25, so the five [prompt overrides](./prompt_overrides.json)
carry over with the same `stock_sha256` digests. Stock captures from `v1.5.25` and `v1.5.26` under
the same profile produce byte-identical rendered prompts (`17,161` chars with local MCP/skills/rules)
and tool schemas (`18` tools), and all 14 Gemini 4 picker IDs send the same requests and `thinkingConfig`.

Upstream's `agy changelog` notes for `1.5.26` cover single-process HTTP MCP isolation and lazy MCP
tool loading via `call_mcp_tool` in `agy acp`, `/credentials` management and remote conversation
search in `--remote-agent`, `conversation_id` on `run_workflow` `agent()` handles, restoring the
default model stream idle timeout to 5 minutes, and fixes for OSC 8 terminal link wrapping and
UTF-8 rune slicing. Leave `AGY_ENABLE_SHARED_SERVER` unset for the tested standalone setup.

To roll back, restore `~/.local/bin/agy-bin.v1.5.25.orig` over `~/.local/bin/agy-bin` and re-apply
(every `--apply` rebuilds from its clean backup and re-signs).
