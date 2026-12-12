# agy-neo

Binary patcher and local harness for Google's Antigravity CLI (`agy v1.5.30`, macOS Apple silicon).
It keeps the real patched Mach-O binary at `~/.local/bin/agy-bin` (from a verified stock backup) and
places a thin wrapper at `~/.local/bin/agy`—requiring zero shell aliases or `~/.zshenv` hacks—to
default auto-compaction to `512K` across all models, disable silent background auto-updates inside
the binary, remove Cortex's 256K/64K context clamps, enable and unify `agy`'s built-in prompt-cache
keepalive across OAuth and local gateways, unlock explicit subagent dropdown models, trim stock
system-prompt bloat and reminders, and clean up the terminal UI.

[Maintenance map](./AGENTS.md) · [Setup](#setup) · [Upgrade](#upgrading-to-a-new-agy-release) ·
[Build the ZIP](#building-the-release-zip) · [Repository layout](#repository-layout)

<p align="center">
  <img src="./assets/hero.svg" width="698" alt="agy-neo terminal UI: folded thought summary, star-marked tool row, breathing Gemini star with running light, and compact status line">
</p>

## What it changes

**Context windows, auto-update safety, subagent models, and gateway routing**
- Defaults `store.AutoCompactOverrideSpec` to `"512K"` directly inside `~/.local/bin/agy-bin`
  whenever `AGY_CLI_AUTO_COMPACT_OVERRIDE` is unset (`#7e`), still honoring live overrides via
  `AUTO_COMPACT_WINDOW` in `agy-neo.conf` or explicit `AGY_CLI_AUTO_COMPACT_OVERRIDE=...`, and
  removes Cortex's remaining 256K checkpointer ceiling and 64K `USER_INPUT` step clamp (`#7a`–`#7d`).
- Disables silent background auto-updates directly inside `updater.triggerUpdateShared` (`auto-update`
  group) while keeping manual `agy update` working natively (updating `~/.local/bin/agy-bin` in
  place via `os.Executable()` without touching the `~/.local/bin/agy` wrapper).
- Disables silent cross-process restart auto-resume inside
  `jetbox_summaries_store.(*Store).InterruptedConversationIDs` (`auto-resume` group) so newly
  started `agy` processes (`agy`, `agy -p`, `agy models`) never hijack live conversations running
  in sibling processes sharing `~/.gemini/antigravity-cli/conversation_summaries.db`.
- Unlocks explicit dropdown model IDs (e.g. `Gemini 4 Neon (XHigh)` / `gemini-4-neon-xhigh`) for
  `invoke_subagent`, `agent.md`, and `run_workflow` under Google OAuth by bypassing the
  `"enable-subagent-dropdown-models"` gate in `cortex.(*CascadeManager).populatePlatformModels`
  (`subagent-models` group).
- Routes local gateway sessions (`agy --settings '{"modelProvider":"gemini"}'`, `AGY_LOCAL_GATEWAY=on`,
  and VS Code `--hub`) through `modelapiccpa` via `AGY_LLM_GATEWAY_*`, keeping `sessionId` account
  affinity intact, listing Gemini 4 Neon and Hydrogen (`Low`–`XHigh`) and Carbon (`Low`–`High`) with native
  effort gauges and `thinkingLevel`, respecting rich `models.list` definitions in
  `~/.gemini/config/config.json` (see [`gateway_models.example.json`](./gateway_models.example.json)
  for Gemini 4 and GPT 6.3 Astra), and assigning background tiers
  (`flash_lite`, `flash`, `pro`) to Hydrogen High, Neon XHigh, and Carbon High.
- Use `gpt-6.3-astra(high)` and `gpt-6.3-astra(xhigh)` in the gateway catalog. The CLI passes
  these custom IDs through to CLIProxyAPI, which sets `reasoning.effort` without separate aliases.

**Built-in prompt-cache keepalive and status line**
- Activates `agy`'s native `modelapiccpa.(*keepAlives)` timer directly inside the Go binary for both
  Google OAuth and local gateway sessions—no external proxy or re-request wrapper script.
- Fires an in-process `maxOutputTokens: 1` touch after `4m30s` of idle time with the full prompt
  prefix preserved (bypassing stock `trimLastBlock`), skips subagent turns and custom gateway
  placeholder models (canceling any active Gemini timer and clearing stale telemetry via
  `stopLocked`), and stops automatically after `CACHE_MAX_TOUCHES` (default `4` in `agy-neo.conf`)
  or on an upstream cache miss.
- Publishes live keepalive state, touch count, and refresh timestamps into `StatusLineData` JSON
  in-process, and triggers a `15s` idle tick so `statusline.sh` is a pure display consumer showing
  model (with live Orchestrator planner/executor tracking), throughput, context usage, cache
  countdown, active Git worktree, and spend—deriving the active `<app_data_dir>` zero-fork from
  `transcript_path` so custom `--app_data_dir` sessions work without hardcoded paths.

**Transcript, thoughts, and running line**
- Streams thoughts live in the transcript and folds finished thoughts into `∴ Thought for 7s (<title>)`
  under `/thinking off`, or grows them in place as a full block with token counts under `/thinking on`
  or `ctrl+o`—orthogonal to `verbosity` (`low` / `medium` / `high`). Thoughts stay separate from tool
  groups.
- Marks running tool calls and pending checklist steps with `⊹`, completed tool calls and active
  checklist steps with `⋆`, and active Swarm status rows with `✦`; quiets the prompt/tool/thought
  palette, stabilizes streaming code-comment contrast, and updates both the prompt bar and fenced
  code / preview syntax highlighting (`native`/`swapoff` dark ↔ `github` light, with separate dark
  and light markdown cache namespaces) live when the terminal switches between light and dark mode.
- Replaces the stock spinner row with a breathing Gemini star, a blue-to-lavender running light over
  one verb per turn, and a progressive effort/elapsed aside (`(12s ⋅ thinking with high effort)`),
  with exact height and `v1.5.19` `pendingLineLayout` scroll-indicator (`↓ N lines`) hit-test
  accounting so both the status line and click targets stay aligned.

**Tool latency and system prompt**
- Disables synchronous pre-tool LLM safety monitors at `agent_monitoring.isMonitorEnabled` so tool
  calls run without an extra model round-trip even when remote Mendel experiments override the
  embedded config.
- Suppresses `<work_efficiently>` (`mixins.(*WorkEfficientlySection).ShouldInclude → false`) and the
  single-tool-turn reminder hook (`prehooks.newWorkEfficientlyReminderHook.func1 → (nil, nil)`) in
  all auth modes (`work-efficiently` group).
- Verifies Google's stock templates by SHA-256 before applying the five
  [prompt overrides](./templates/v1.5.30/README.md). In a clean profile they reduce the system
  instruction from 13,562 to 6,363 characters and preserve all 15 tool schemas.

**Multimodal hygiene (skills, audio guard hook, and MCP screenshot defaults)**
- Ships two Antigravity-only skills ([`skills/visual-inspect/`](./skills/visual-inspect/SKILL.md)
  and [`skills/audio-inspect/`](./skills/audio-inspect/SKILL.md)), synced as real files into
  `~/.gemini/config/skills/` on `--apply` (never symlinked, so `ReadFileTool`'s `EvalSymlinks`
  permission check keeps built-in read auto-approval across workspaces), isolating multi-image
  review, Chrome DevTools loops, and transcoded audio review into fresh one-shot `1×` subagents.
- Ships a `PreToolUse` `read_file|view_file` guard
  ([`hooks/scripts/audio_read_guard.sh`](./hooks/scripts/audio_read_guard.sh), merged cleanly into
  `~/.gemini/config/hooks.json` under `"audio-read-guard"` without overwriting other user hooks)
  that blocks oversized raw audio (`>500 KB` uncompressed `.wav`/`.flac`/`.aiff`/`.caf`/`.pcm`,
  `>10 MB` compressed audio) with explicit `ffmpeg` transcoding commands into `/tmp/agy-audio/`
  instead of silently mutating tool inputs.
- Provides a sanitized [`mcp_config.example.json`](./mcp_config.example.json) reference for
  `chrome-devtools-mcp` (`--screenshotFormat=webp --screenshotQuality=80 --screenshotMaxWidth=1536`,
  leaving `--screenshotMaxHeight` unset so `fullPage` captures stay readable).

## Safety model

- **Clean backup rebuilds.** Every `--apply` starts from `~/.local/bin/agy-bin.v1.5.30.orig` and
  re-signs `~/.local/bin/agy-bin`; `--revert` restores the unpatched binary.
- **Per-group symbol and anchor resolution.** Patch sites resolve from Go's `__lrodata_gopcln`
  symbol table with per-group symbol isolation (`agy_patch/registry.py`), surrounding instruction
  patterns, and dynamic stack/struct offsets rather than fixed addresses.
- **Reviewed instruction shapes.** `site_shapes.json` stores the normalized stock instruction shape
  for every code site; `--apply` refuses unreviewed upstream changes until inspected and recorded
  with `--accept-shapes`.
- **Valid Go stack maps.** Patched code never introduces function calls at unmapped PCs.
- **Loopback rehearsal.** `probe_agy.py rehearse` exercises wire requests and PTY screens on
  isolated copies before touching `~/.local/bin/agy-bin`.

## Setup

Requires macOS on Apple silicon, Python 3.12+, `jq`, and Xcode Command Line Tools (`codesign`).

1. Place stock `agy v1.5.30` at `~/.local/bin/agy` (or `~/.local/bin/agy-bin`).
2. Apply the binary patch—automatically migrating `~/.local/bin/agy` → `~/.local/bin/agy-bin`,
   installing the unified wrapper (`hub-wrapper.sh`) at `~/.local/bin/agy`, and syncing
   `statusline.sh`, `title.sh`, `agy-neo.conf`, plus the `skills/` and `audio-read-guard` hook in
   `~/.gemini/config/` (no `~/.zshrc` alias or `~/.zshenv` exports required):
   ```sh
   python3 patch_agy.py --apply
   ```
   To change the auto-compaction threshold later (no re-patch needed), edit `AUTO_COMPACT_WINDOW`
   in `~/.gemini/antigravity-cli/agy-neo.conf`, run `python3 patch_agy.py --status --set-window 800K`,
   or pass `AGY_CLI_AUTO_COMPACT_OVERRIDE=80% agy` for a single session. Use `--set-window off`
   to follow the model's default limit. The status line uses the effective limit and the latest
   API-reported input including cache reads. The CLI's own `/context` uses its local estimate.
3. Enable the status line (and optional OSC 2 terminal title) in `~/.gemini/antigravity-cli/settings.json`:
   ```json
   "statusLine": {"type": "command", "command": "~/.gemini/antigravity-cli/statusline.sh", "enabled": true},
   "title": {"type": "command", "command": "~/.gemini/antigravity-cli/title.sh", "enabled": true}
   ```
4. Optional local gateway (CLIProxyAPI on `127.0.0.1:5233`):
   ```sh
   cp agy-gateway.env.example ~/.gemini/agy-gateway.env && chmod 600 ~/.gemini/agy-gateway.env
   ```
   Set `CPA_API_KEY` in `~/.gemini/agy-gateway.env`. Plain `agy` uses Google OAuth;
   `AGY_LOCAL_GATEWAY=on agy` or `agy --settings '{"modelProvider":"gemini"}'` routes through the
   local gateway via `modelapiccpa` for every interactive and non-interactive caller (including
   daemons and scripts).
5. Run `python3 probe_agy.py doctor -v`. On v1.5.30 the matching stock backup resolves
   167 sites in 21 groups, including 5 prompt overrides and 149 reviewed code shapes.
   Use `python3 patch_agy.py --status -v` for individual addresses and settings.

## Upgrading to a new `agy` release

Silent background auto-update is disabled inside `~/.local/bin/agy-bin` so upstream releases never
overwrite the patched binary unseen. Use `python3 check_agy_update.py --fetch DIR` to download and
verify the new stock binary in an empty directory. Run its `changelog` subcommand for the bundled
notes, which can be newer than Google's public changelog. Compare the affected Go functions with
the previous stock binary using `inspect_agy.py`. If upstream now does what a patch does, check
whether the patch can retire before carrying it forward.

Start with an offline check of the verified candidate, then rehearse on copies.

```sh
python3 probe_agy.py doctor --stock DIR/unpacked/antigravity -v
python3 probe_agy.py rehearse --stock DIR/unpacked/antigravity
```

The doctor reports independent resolver failures, blocked dependencies and unreviewed shapes
even before a new prompt package exists. Rehearsal can scaffold that package when stock digests
match. Review changed originals, the rendered prompts and each instruction change before
accepting shapes. See [authoring pitfalls](./references/context-window-patch.md#5-authoring-pitfalls)
and the [v1.5.30 upgrade notes](./templates/v1.5.30/README.md).

Both commands return 1 for a failure or blocking review and 2 for pending comparisons or
incomplete testing. A same-build rehearsal exercises the code but cannot prove an upgrade.
With no candidate and no upstream update, rehearsal reports that it ran no checks and exits 0.
`--dir` selects a parent directory. Each run creates a fresh private child. The report prints
the path to the copies, prompts and screens.

Once reviewed, install the tested `new/agy` as `~/.local/bin/agy-bin` and its matching
`new/agy.v<version>.orig` as `~/.local/bin/agy-bin.v<version>.orig`. Keep the previous build
until verification finishes. Stage files in the destination directory and rename them into
place. Do not fetch a different build between rehearsal and installation. A default
`python3 patch_agy.py --apply` rebuilds from that backup and syncs the local scripts, skills
and hooks. An explicit `--apply --binary FILE` only patches the named copy and creates its backup.
Run `python3 probe_agy.py doctor` and `python3 probe_agy.py live` after installation.

## Building the release ZIP

From the release commit, set `version` to the supported upstream `agy` version:

```sh
version=v1.5.30
mkdir -p dist
git archive --format=zip --prefix="agy-neo-$version/" --output="dist/agy-neo-$version.zip" HEAD
unzip -tq "dist/agy-neo-$version.zip"
```

The archive contains tracked files from `HEAD`. Stock and patched binaries, local settings,
captured prompts, and caches stay out of the release ZIP.

## Repository layout

| Path | Role |
| :--- | :--- |
| [`patch_agy.py`](./patch_agy.py), [`agy_patch/`](./agy_patch/) | Modular binary & prompt-template patcher CLI (`--status`, `--apply`, `--revert`, `--accept-shapes`, `--set-window`) backed by `agy_patch/{asm,symbols,paths,caves,cortex,tui_styles,thoughts,pending,keepalive,registry,ops}.py`. |
| [`probe_agy.py`](./probe_agy.py) | Offline installation and candidate checks (`doctor`), plus loopback verification (`wire`, `tui`, `live`, `sites`, and end-to-end `rehearse`). |
| [`check_agy_update.py`](./check_agy_update.py) | Queries the official manifest for newer releases; `--fetch` downloads and verifies SHA-512. |
| [`inspect_agy.py`](./inspect_agy.py) | Parses Go `pclntab` symbols, `BL` call targets, string literals, and TUI palette/style tables. |
| [`capture_prompt.py`](./capture_prompt.py), [`prompt_templates.py`](./prompt_templates.py) | Captures rendered prompts and tool schemas; inspects and validates embedded `.tmpl` slots. |
| [`templates/v1.5.30/`](./templates/v1.5.30/README.md) | System-prompt overrides, stock SHA-256 digests, and upgrade notes for `agy v1.5.30`. |
| [`hub-wrapper.sh`](./hub-wrapper.sh) | Installed at `~/.local/bin/agy` (execs `~/.local/bin/agy-bin`): exports `agy-neo.conf` overrides and routes `AGY_LOCAL_GATEWAY=on` / `modelProvider: "gemini"` sessions across interactive and daemon callers with zero shell aliases. |
| [`agy-neo.conf`](./agy-neo.conf), [`statusline.sh`](./statusline.sh), [`title.sh`](./title.sh) | Policy file (`~/.gemini/antigravity-cli/agy-neo.conf`), zero-fork `<app_data_dir>`-aware status line (`CacheKeepalive` & `AUTO_COMPACT_WINDOW`), and OSC 2 terminal title script (`<glyph> <dir> ⋅ <title>`). |
| [`skills/`](./skills/), [`hooks/`](./hooks/), [`mcp_config.example.json`](./mcp_config.example.json), [`gateway_models.example.json`](./gateway_models.example.json) | Antigravity-only multimodal skills (`visual-inspect`, `audio-inspect`), `PreToolUse` `audio-read-guard` hook + script synced on `--apply`, sanitized `chrome-devtools-mcp` WebP screenshot config, and gateway model catalog for Gemini 4 and GPT 6.3 Astra. |
| [`consult_gemini_mcp.py`](./consult_gemini_mcp.py) | MCP server delegating queries to a shared `agy acp` process. |
| [`assets/`](./assets) | Hero SVG rendered from the patch's own spinner frames and palette. |
| [`diagnostics/`](./diagnostics) | Standalone upstream protocol and cache-TTL probes kept for reference. |

## Technical references

- [`context-window-patch.md`](./references/context-window-patch.md) — binary patch specification, keepalive telemetry layout, and authoring pitfalls.
- [`pending-line.md`](./references/pending-line.md) — running-line spinner, light sweep, verb selection, scroll-indicator span, and viewport height accounting.
- [`tui-styles-and-palette.md`](./references/tui-styles-and-palette.md) — palette slots, `Styles` offsets, and TUI rendering internals.
- [`subagents-and-models.md`](./references/subagents-and-models.md) — subagent definitions, OAuth vs. Gateway tiers, `ModelOptions` unlock, and `4×` `custom_agent` quota mechanics.
- [`hub-and-vscode-extension.md`](./references/hub-and-vscode-extension.md) — `--hub` architecture, VS Code extension integration, and gateway routing.
- [`system-prompt.md`](./references/system-prompt.md) — prompt assembly order, template slots, and `work-efficiently` suppression.

## License

[MIT](./LICENSE). Not affiliated with Google.
