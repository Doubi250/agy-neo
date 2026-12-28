# agy v1.6.1 upgrade notes

The macOS arm64 build resolves **208 sites in 23 groups** (193 code shapes recorded in
[site_shapes.json](../../site_shapes.json), including 46 new shapes for v1.6.1, `helium-gateway`,
and `context-window-ui`). The stock binary is 300,404,064 bytes and has SHA-256
`dac8e7543ff4327494157505beac2f0ceb9f4f36c8a2040a7508da451c3c202f`.

## Changes since v1.6.0

- **Multimodal `read_file` and cleaner text reads.** `read_file` now omits `<line>:` prefixes on
  text reads by default and adds structured options for documents, spreadsheets, images, audio,
  and video (`DocumentOptions`, `SpreadsheetOptions`, `ImageOptions`, `AudioOptions`,
  `VideoOptions`), expanding the `read_file` tool schema from 843 to 8,645 characters.
- **Agent Plugins 1.1.0 and media-only prompts.** Portable `hooks.json` files from 1.1.0 plugins
  load in local sessions, and interactive turns accept image-only or media-only prompts with full
  recall and `/rewind` support.
- **Terminal integration and startup.** OSC 9;4 progress indicators enable inside `tmux` by
  default, OSC 7501 sends conversation titles in the `title` field across every state, Agent View
  activates immediately at launch without waiting on feature flags, and headless modes stop
  probing `/dev/tty`. Run `agy changelog` for the full upstream notes.

## Patch behavior

- **User-prompt separator block (#24, `agy_patch/tui_styles.py`).** Upstream trimmed `Styles`
  from 71,136 to 70,504 bytes, adding two 8-byte tail copy instructions to the
  `userPromptSeparator` setup inside `render.renderUserPrompt` (80 bytes instead of 72). Site 24
  now scans for the variable-length block (`72..96B`) and neutralizes it cleanly on both v1.6.0
  and v1.6.1.
- **Auto-retiring Gemini Helium gateway catalog (`helium-gateway`, 31 sites,
  `agy_patch/helium.py`).** Stock v1.6.1 exposes Gemini Helium only over Cloud Code OAuth and
  omits it from `defaultmodels` and `geminimodels`. This group repurposes the four deprecated
  Flash donor slots (`gemini-3.6-flash-{low,medium,high}` and `gemini-3.7-flash-low`) so local
  gateway sessions resolve `Gemini Helium (Low/Medium/High/XHigh)` natively with effort gauges,
  1M context, prompt-cache keepalive, and `models/gemini-helium` plus `thinkingLevel` `LOW`
  through `XHIGH` on the wire. It retires automatically once upstream ships `GeminiHelium`.
- **Interactive 4-tier context window selector (`context-window-ui`, 8 sites,
  `agy_patch/ctx_ui.py` + `agy_patch/cortex.py`).** Restores live switching across `256K`,
  `375K`, `512K`, and `700K` in both `/model` (`Tab` forward, `Shift+Tab` backward, rendered as
  `256K  375K  [512K]  700K  (Tab)`) and `/context` (`Tab`/`→` forward, `←` backward, with live
  redraw and updated footer hint). Six zero-call leaves in `halloween.renderLogoWith` share a
  process-wide `ctx_choice` byte so changes apply on the next turn via `AutoCompactOverrideSpec`
  and `ServerBackend.ContextWindow` even after closing either overlay with `Esc`.
- **Launcher and status line (`hub-wrapper.sh`, `statusline.sh`, `gateway_models.example.json`,
  `agy-gateway.env.example`).** Local gateway defaults switch from `gemini-4-hydrogen-*` to
  `gemini-helium-*`, and `statusline.sh` renders Gemini Helium as `He-<effort>`.
- **Prompt.** All 16 embedded templates and the clean-profile system instruction match v1.6.0
  byte for byte. Only the upstream `read_file` tool schema grew (+7,802 chars, ~+2.6k tokens in
  `/context`).

## Verification

- `python3 -m unittest discover -s tests -v`: 20/20 passed (covering cave layout bounds, Helium
  gateway defaults, `statusline.sh` `He-xhigh` and `256K`/`375K`/`512K`/`700K` windows).
- `python3 probe_agy.py doctor -v`: 208 sites (5 prompt), 193 code shapes, 23/23 groups.
- `python3 probe_agy.py rehearse --stock ...` and `python3 probe_agy.py live`: all 15 picker IDs
  (including all 4 Gemini Helium tiers) sent expected wire requests; TUI screen diffs against
  patched v1.6.0 reflected only the random turn verb and upstream's larger `read_file` tool
  schema; the live probe verified `models/gemini-helium`, `SessionId`, keepalive registration
  (`state=1, left=12`), live `/context` switching `512K -> 700K -> 375K -> 256K` propagating to
  subsequent turn status-line percentages, DEC 2031 theme switching, and `/thinking off|on`.

For a stock restore use `python3 patch_agy.py --revert` with
`~/.local/bin/agy-bin.v1.6.1.orig` present. This restores v1.6.1 without patches.
