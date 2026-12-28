# agy-neo (Windows x86-64)

Windows x86-64 support inside [`Doubi250/agy-neo`](https://github.com/Doubi250/agy-neo) (forked from [`appautomaton/agy-neo`](https://github.com/appautomaton/agy-neo)) for Google Antigravity CLI (`antigravity-cli.exe`), covering all 22 upstream functional and TUI patch groups plus 4 Windows groups (`keepalive-interval`, `prompt-pins`, `oauth-custom-models`, `tui-brand`), paired with `agy-powerline` (`$cache`) and Scoop `local/agy-neo`.

## Scope (193 sites across 26 groups on v1.6.4)

| Group | What it does |
| --- | --- |
| `context-window` | Removes 256K / 64K auto-compact clamps and switches default `"1000K"` -> `"512K"` with `256K`/`375K`/`512K`/`700K` presets in `halloween.renderLogoWith` (respects `AGY_CLI_AUTO_COMPACT_OVERRIDE`) |
| `context-window-ui` | Adds interactive `/model` (`Tab`/`Shift+Tab`) and `/context` (`Tab`/`←`/`→`) auto-compact threshold selector (`256K`/`375K`/`512K`/`700K`), synced with `ServerBackend.ContextWindow` |
| `auto-update` | Disables background self-update via `env.IsOnOrDefault` (`AGY_CLI_DISABLE_AUTO_UPDATE`) while keeping explicit `agy update` functional |
| `auto-resume` | Prevents auto-resuming sibling sessions (`InterruptedConversationIDs -> nil`) |
| `tool-monitors` | Disables `agent_monitoring.isMonitorEnabled` (`false`) |
| `palette-typography` | Removes high-saturation blues in `terminal`, uses reverse-video selection, faint `>` / ToolArgs / CoT headers, colorless bold tool names, warm `code`, full-width adaptive user bar, and 1-line `StickyPrompt` |
| `command-elbow` | Styles `  ⎿  ` command-output elbows with the reply's faint style instead of the user bar's |
| `color-scheme` | Enables DEC mode 2031 live theme notifications and translates dark/light events into OSC 11 background re-queries |
| `code-theme` | Fixes `#999999` -> `#979797` Chroma comment shimmer and switches blocks/previews + markdown cache keys to `github` (`light`) on light terminals |
| `spinner` | Replaces braille spinner with 24-frame breathing Gemini star, stage-colored running light, 100ms sweep, single gap row, and short-text ping-pong |
| `pending-verbs` | Picks 1 of 24 stargazing verbs per turn from `turnStart` nanoseconds |
| `pending-line` | Replaces `...` with `…`, adds turn-wide adaptive `(8s ⋅ thinking with high effort)` aside, and suppresses per-phase timer shimmer |
| `tool-marks` | Replaces `●`/`○` with `⋆`/`⊹` across transcript/step rows and `✦` on Swarm status rows |
| `thought-grouping` | Prevents collapsing consecutive thoughts or absorbing a preceding thought into tool groups |
| `cot-rendering` | Styles CoT headers with `∴ Thought...`, removes 2-space body indent, applies Faint+Italic, and collapses `\n\n\n` -> `\n\n` |
| `live-thinking` | Streams live thoughts with `∴ ` prefix and keeps in-flight thoughts visible while running |
| `thought-block` | Separates `/thinking` from `/verbosity`: single-line collapsed `∴ Thought for Ns (<first line>)` or full expanded CoT block |
| `work-efficiently` | Disables bloated work-efficiently system prompt section and verifies upstream's retired empty `work_efficiently_reminder` hook |
| `subagent-models` | Exposes full planner model catalog in `/models` & subagent picker |
| `statusline-refresh` | Adds a 15s idle ticker in `userInputLoop` for live countdown telemetry |
| `cache-keepalive` | Preserves gateway `SessionId`, routes gateway requests through `KeepAliveSession`, guards nil `FeatureProvider` (`claude-keepalive-stop-on-close` + `split-claude-system-prompt`), skips subagents/placeholder models, installs `trimLastBlock` cave, honors `AGY_CACHE_MAX_TOUCHES`, and exports 52-bit pointer-keyed telemetry to `StatusLineData.CacheKeepalive` |
| `keepalive-interval` | *(Windows extra)* Tightens `KeepAliveSession.scheduleNextPingLocked` idle touch interval from 270s (4m30s) to 210s (3m30s) |
| `prompt-pins` | *(Windows extra)* Enables `freeze-customization-prompt` in `customizations.(*PromptPins).lookupOrPin` (1h idle / 4h max) |
| `oauth-custom-models` | *(Windows extra)* Unlocks `customModels` & `hubCustomModels` (`jetski_state.pbtxt`) in Google OAuth CLI & ACP sessions so OAuth models (e.g. Neon) and `gemini-api://` custom models (e.g. Magpie DeepSeek) coexist in `/model` and native `/swarm` |
| `tui-brand` | *(Windows extra)* Changes the TUI top banner & UI title from `"Antigravity CLI"` to `"Antigravity Neo"` as an immediate visual indicator that patches are loaded |
| `prompt` | Replaces Google system prompt templates with concise SHA-256-verified overrides (`v1.5.21`–`v1.6.4`) |

> **Note**: All 22 upstream binary patch groups plus 4 Windows extras (`keepalive-interval`, `prompt-pins`, `oauth-custom-models`, `tui-brand`) are active by default (`excluded_groups = []`). Pass `--exclude <group>` (repeatable/comma-separated) or set `AGY_NEO_EXCLUDE_GROUPS` to opt out of specific groups and their dependents. On Windows, live telemetry (`↻N XmYYs` / `↻N cool` / `✗cache`) is rendered directly by `agy-powerline` via `$cache`, while upstream `statusline.sh` / `hub-wrapper.sh` continue to be regression-tested on Ubuntu CI.

## Usage

```powershell
# Inspect binary patch state
python -X utf8 patch_agy.py --status -v --binary D:\ProgramData\Scoop\apps\agy-neo\current\antigravity-cli.exe

# Apply patches + sync ~/.gemini/config/{skills,hooks} and ~/.gemini/antigravity-cli/agy-neo.conf (add --exclude group1,group2 to opt out)
python -X utf8 patch_agy.py --apply --binary D:\ProgramData\Scoop\apps\agy-neo\current\antigravity-cli.exe

# Verify without touching live installation (add --wire for zero-quota 127.0.0.1 GenerateContent behavioral check, or --wire-only on a patched exe)
python -X utf8 probe_agy_win.py --wire --binary D:\ProgramData\Scoop\apps\agy-neo\current\antigravity-cli.exe.v1.6.4.orig

# Check upstream Windows release manifest
python -X utf8 check_agy_update_win.py

# Check upstream appautomaton/agy-neo & deterministic Windows compatibility (zero-AI, read-only without --apply)
python -X utf8 sync_upstream.py --binary D:\ProgramData\Scoop\apps\agy-neo\current\antigravity-cli.exe

# Standalone strict read-only upstream metadata review
python -X utf8 upstream_review.py --skip-binary
```

## Upstream Tracking & Hardened Merge-Check Pipeline

[`sync_upstream.py`](./sync_upstream.py), [`upstream_review.py`](./upstream_review.py), [`inspect_windows_ui_layout.py`](./inspect_windows_ui_layout.py), [`upstream_state.json`](./upstream_state.json), and [`AGENTS.md`](./AGENTS.md) track [`appautomaton/agy-neo`](https://github.com/appautomaton/agy-neo) (`main`) using **`sync_mode: "upstream_first"`**:

- **Wait-for-upstream policy (`upstream_first`)**:
  - When Google ships a newer `antigravity-cli` release before `appautomaton/agy-neo` supports it, automated workflows **wait for upstream to update first** while CI falls back to verifying `upstream_state.json`'s pinned `latest_verified_win64` binary so binary patch validation is never silently skipped.
- **Hardened zero-AI classification & verification (`sync_upstream.py`)**:
  - Validates `upstream_state.json` schema/SHAs upfront, rejects path traversal / control characters / unknown git statuses, unconditionally escalates deleted `direct_sync` files and sensitive renames to `manual_review`, fails closed on empty or API-capped (300+) GitHub compare responses, and refuses partial writes when any blocking change is present.
  - **Shared cross-platform configs, upstream-synced prompt overrides, shared constants & symbol aliases**: `agy_patch_win/` imports symbols, `any_of` symbol aliases (`inherit_upstream_symbol_aliases`), context-window presets/bars, spinner frames, verbs, palette colors, marks, and format strings directly from `agy_patch/`, and `sync_upstream.py` uses AST diffing (`auto_inherited`) so upstream tweaks to shared constants, comments, or docstrings merge cleanly without manual porting.
  - **ARM64-only resolver edits verified by `--wire` trial (`--accept-win64-trial`)**: when upstream edits only existing resolver files (`agy_patch/*.py` excluding `ops.py`) without changing `GroupSpec` sets or normalized `site_shapes.json` keys, `sync-upstream.yml` opens a PR from `auto/sync-upstream` iff `probe_agy_win.py --wire` and all unit gates pass on Windows x64.
  - **Tiered degradation & shared caves**: separates patch groups into **`core` (9)** and **`cosmetic` (17)** tiers (`patch_agy.py --apply --allow-degraded` skips broken cosmetic TUI groups & dependents without blocking functional fixes), resolves Go struct field offsets directly from RTTI (`pe.go_struct_field_offsets`), allocates `context-window` + `context-window-ui` leaves in dead `halloween.renderLogoWith`, and uses [`agy_patch_win/disasm.py`](./agy_patch_win/disasm.py) (`iced-x86` semantic decoding with automatic pure-stdlib fallback).
- **Flagged for manual / AI x64 porting (exit code `2`)**:
  - Structural/logic AST changes inside `agy_patch/{cortex,ctx_ui,keepalive,pending,caves,thoughts,tui_styles,registry,symbols,ops}.py`, newly added or removed patch groups, `skills/` / `hooks/` / `consult_gemini` updates, or official binaries whose stock prompt SHA-256 or x64 instruction shapes broke resolver checks (with bounded `iced-x86` semantic disassembly attached to the report & `upstream-sync` Issue).
- **Scoop release gate (`latest_verified_win64` in [`upstream_state.json`](./upstream_state.json)) & retired `auto_heal_claude.py`**:
  - `upstream_state.json` records `latest_verified_win64` (`version`, `build`, `url`, `sha512`) only after `upstream_first` and `probe_agy_win.py --wire` succeed; `Doubi250/scoop-local` gates `checkver`/`autoupdate` on this field so unadapted upstream releases are never pushed prematurely.
  - Legacy `auto_heal_claude.py` is retired and always exits `2` without modifying files.
- **CI & Automation** (`.github/workflows/ci-win64.yml`, `.github/workflows/sync-upstream.yml`):
  - `ci-win64.yml` runs on `push`/`pull_request` to `main`, `workflow_dispatch`, and every 12h with two jobs:
    1. `verify-win64` (`windows-latest`): `iced-x86`, `compileall`, `probe_agy_win.py --guards-only`, `sync_upstream.py --self-test`, `upstream_review.py --self-test`, Windows unit gates (`test_sync_production_gate`, `test_windows_ui_layout`, `test_inspect_styles`), `consult_gemini_mcp.py` stdio smoke test, stock Go UI layout contract (`inspect_windows_ui_layout.py`), full `probe_agy_win.py --in-place --wire` + SHA-512 revert verification, and read-only `sync_upstream.py --skip-binary` check.
    2. `upstream-regression` (`ubuntu-22.04`): `zsh -n` syntax check on `statusline.sh` & `hub-wrapper.sh`, pinned-baseline `test_statusline_upstream_ui.py`, `test_upgrade.py`, and `test_maintenance.py`.
  - `sync-upstream.yml` runs every 12h on `windows-latest`, verifies clean/trial upstream merges on `auto/sync-upstream` and opens/updates a PR gated by CI (never bypassing PR checks with direct push to `main`), or opens/updates an `upstream-sync` Issue with deduplicated `@owner` notification when manual x64 porting is required.

## Harness & Companion Components

- **Skills** (`skills/visual-inspect`, `skills/audio-inspect`): synced as real files under `~/.gemini/config/skills/` (no symlinks required).
- **Hook** (`hooks/audio_read_guard.py`): registered under `audio-read-guard` in `~/.gemini/config/hooks.json` to block raw >2 MB WAV / >10 MB compressed audio reads and guide `ffmpeg` transcoding.
- **`agy-powerline` Patch #8** (`agy_powerline/cache_keepalive_patch.js`): adds `BigInt`-safe 52-bit `cache_keepalive` decoding (`$cache`) reading `~/.gemini/antigravity-cli/agy-neo.conf`.
- **`consult_gemini` MCP** (`consult_gemini_mcp.py`, `consult_gemini/`): cross-platform Hub IPC (Windows uses `127.0.0.1:0` loopback + token auth in `hub.json`, `msvcrt.locking`, detached daemon, threaded stdin reader).
