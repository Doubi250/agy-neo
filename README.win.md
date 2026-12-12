# agy-neo (Windows x86-64)

Windows x86-64 support inside [`Doubi250/agy-neo`](https://github.com/Doubi250/agy-neo) (forked from [`appautomaton/agy-neo`](https://github.com/appautomaton/agy-neo)) for Google Antigravity CLI (`antigravity-cli.exe`), covering all 22 upstream functional and TUI patch groups plus 2 optional Windows groups (`keepalive-interval`, `prompt-pins`), paired with `agy-powerline` (`$cache`) and Scoop `local/agy-neo`.

## Scope (171 sites across 24 groups on v1.5.29)

| Group | What it does |
| --- | --- |
| `context-window` | Removes 256K / 64K auto-compact clamps and switches default `"1000K"` -> `"512K"` (still respects `AGY_CLI_AUTO_COMPACT_OVERRIDE`) |
| `auto-update` | Disables background self-update while keeping explicit `agy update` functional |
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
| `work-efficiently` | Disables bloated work-efficiently system prompt section & periodic reminder |
| `subagent-models` | Exposes full planner model catalog in `/models` & subagent picker |
| `statusline-refresh` | Adds a 15s idle ticker in `userInputLoop` for live countdown telemetry |
| `cache-keepalive` | Preserves gateway `SessionId`, routes gateway requests through `keepAlives`, guards nil `FeatureProvider` (`split-claude-system-prompt`), skips subagents/placeholder models, NOPs `trimLastBlock` cave, honors `AGY_CACHE_MAX_TOUCHES`, and exports 52-bit telemetry to `StatusLineData.CacheKeepalive` |
| `keepalive-interval` | *(Windows extra)* Tightens `scheduleNextPingLocked` idle touch interval from 270s (4m30s) to 210s (3m30s) |
| `prompt-pins` | *(Windows extra)* Enables `freeze-customization-prompt` in `customizations.(*PromptPins).lookupOrPin` (1h idle / 4h max) |
| `tui-brand` | Changes the TUI top banner & UI title from `"Antigravity CLI"` to `"Antigravity Neo"` as an immediate visual indicator that patches are loaded |
| `prompt` | Replaces Google system prompt templates with concise SHA-256-verified overrides (`v1.5.21`–`v1.5.29`) |

> **Note**: All 22 upstream binary patch groups plus 2 Windows extras (`keepalive-interval`, `prompt-pins`) are active by default (`excluded_groups = []`). Pass `--exclude <group>` (repeatable/comma-separated) or set `AGY_NEO_EXCLUDE_GROUPS` to opt out of specific groups and their dependents. Upstream shell helpers (`statusline.sh`, `title.sh`) are omitted because live telemetry (`↻N XmYYs` / `↻N cool` / `✗cache`) is rendered directly by `agy-powerline` via `$cache`.

## Usage

```powershell
# Inspect binary patch state
python -X utf8 patch_agy.py --status -v --binary D:\ProgramData\Scoop\apps\agy-neo\current\antigravity-cli.exe

# Apply patches + sync ~/.gemini/config/{skills,hooks} and ~/.gemini/antigravity-cli/agy-neo.conf (add --exclude group1,group2 to opt out)
python -X utf8 patch_agy.py --apply --binary D:\ProgramData\Scoop\apps\agy-neo\current\antigravity-cli.exe

# Verify without touching live installation (add --wire for zero-quota 127.0.0.1 GenerateContent behavioral check, or --wire-only on a patched exe)
python -X utf8 probe_agy_win.py --wire --binary D:\ProgramData\Scoop\apps\agy-neo\current\antigravity-cli.exe.v1.5.29.orig

# Check upstream Windows release manifest
python -X utf8 check_agy_update_win.py

# Check upstream appautomaton/agy-neo & deterministic Windows auto-adaptation (zero-AI)
python -X utf8 sync_upstream.py --binary D:\ProgramData\Scoop\apps\agy-neo\current\antigravity-cli.exe
```

## Upstream Tracking & Zero-AI Auto-Adaptation

[`sync_upstream.py`](./sync_upstream.py), [`upstream_state.json`](./upstream_state.json), and [`AGENTS.md`](./AGENTS.md) track [`appautomaton/agy-neo`](https://github.com/appautomaton/agy-neo) (`main`) using **`sync_mode: "upstream_first"`**:

- **Wait-for-upstream policy (`upstream_first`)**:
  - When Google ships a newer `antigravity-cli` release before `appautomaton/agy-neo` supports it, both automated workflows and agents **wait for upstream to update first** and merge `upstream/main` rather than rushing ahead. Pass `--allow-ahead-of-upstream` to `sync_upstream.py` only if you intentionally want to adapt ahead of upstream.
- **Auto-adapted without AI (`--apply`)**:
  - **Shared cross-platform configs, upstream-synced prompt overrides, shared constants & symbol aliases**: `agy_patch_win/` imports symbols, `any_of` symbol aliases (`inherit_upstream_symbol_aliases`), spinner frames, verbs, palette colors, marks, and format strings directly from `agy_patch/`, and `sync_upstream.py` uses AST diffing (`auto_inherited`) so upstream tweaks to shared constants, comments, or docstrings merge cleanly without AI intervention.
  - **ARM64-only resolver edits verified by `--wire` trial (`--accept-win64-trial`)**: when upstream edits only existing resolver files (`agy_patch/*.py` excluding `ops.py`) without changing `GroupSpec` sets or normalized `site_shapes.json` keys, `sync-upstream.yml` merges `upstream/main` on a trial branch and auto-merges iff `probe_agy_win.py --wire` passes all active sites on Windows x64.
  - **Tracked `agy` releases**: separates patch groups into **`core` (9)** and **`cosmetic` (15)** tiers (`patch_agy.py --apply --allow-degraded` skips broken cosmetic TUI groups & dependents without blocking functional fixes), resolves Go struct field offsets directly from RTTI (`pe.go_struct_field_offsets` on `*render.Styles`, `*types.SchemeColors`, `*lipgloss.Style`), falls back `AutoCompactOverrideSpec` from `.text` tail padding to dead `halloween.paint`, and uses [`agy_patch_win/disasm.py`](./agy_patch_win/disasm.py) (`iced-x86` semantic decoding for `statusline_refresh.py`, `cortex.py`, `keepalive.py`, `tui_styles.py`, `x64.py` with automatic pure-stdlib fallback when `iced-x86` is absent).
- **Flagged for manual / AI x64 porting (exit code `2`)**:
  - Structural/logic AST changes inside `agy_patch/{cortex,keepalive,pending,caves,thoughts,tui_styles,registry,symbols,ops}.py`, newly added patch groups, `skills/` / `hooks/` / `consult_gemini` updates, or official binaries whose stock prompt SHA-256 or x64 instruction shapes broke resolver checks (when a group fails to resolve, `sync_upstream.py` automatically attaches bounded `iced-x86` semantic disassembly annotated with Go `CALL` symbols and `.rdata` string previews — falling back to Intel `objdump` or hex previews — into the Markdown report & `upstream-sync` Issue).
- **Scoop release gate (`latest_verified_win64` in [`upstream_state.json`](./upstream_state.json)) & manual repair helper ([`auto_heal_claude.py`](./auto_heal_claude.py))**:
  - `upstream_state.json` records `latest_verified_win64` (`version`, `build`, `url`, `sha512`) only after `upstream_first` and `probe_agy_win.py --wire` succeed; `Doubi250/scoop-local` gates `checkver`/`autoupdate` on this field so unadapted upstream releases are never pushed prematurely.
  - `auto_heal_claude.py` remains available for manual, opt-in invocation in an isolated Git worktree (it is no longer auto-triggered during Scoop `post_install`).
- **Automation & privacy-hardened AI repair (`ai-repair` Environment)** (`.github/workflows/sync-upstream.yml`, [`ci_ai_repair.py`](./ci_ai_repair.py)):
  - Runs every 12h on `windows-latest`, merges clean `upstream/main` or `--wire`-verified ARM64-only updates into `main`.
  - When `--wire` fails on a clean/trial sync, when a scheduled `needs_manual_port` run finds matching upstream `templates/v<ver>/` with no open `auto/ai-repair-v<ver>` PR, or when `workflow_dispatch` enables `run_ai_repair`, the `ai-repair` job enters the `ai-repair` GitHub Environment (required reviewer approval, `main`-only deployment policy, Environment Secrets for API base URL/key/model, stripped GitHub tokens from AI subprocess env, redacted logs/PR body), verifies all active sites with `--wire`, and opens a review PR without auto-merging.

## Harness & Companion Components

- **Skills** (`skills/visual-inspect`, `skills/audio-inspect`): synced as real files under `~/.gemini/config/skills/` (no symlinks required).
- **Hook** (`hooks/audio_read_guard.py`): registered under `audio-read-guard` in `~/.gemini/config/hooks.json` to block raw >500 KB WAV / >10 MB compressed audio reads and guide `ffmpeg` transcoding.
- **`agy-powerline` Patch #8** (`agy_powerline/cache_keepalive_patch.js`): adds `BigInt`-safe 52-bit `cache_keepalive` decoding (`$cache`) reading `~/.gemini/antigravity-cli/agy-neo.conf`.
- **`consult_gemini` MCP** (`consult_gemini_mcp.py`, `consult_gemini/`): cross-platform Hub IPC (Windows uses `127.0.0.1:0` loopback + token auth in `hub.json`, `msvcrt.locking`, detached daemon, threaded stdin reader).
- **CI** (`.github/workflows/ci-win64.yml`): runs every 12h on `windows-latest` against Google's official `windows_amd64.json` release.
