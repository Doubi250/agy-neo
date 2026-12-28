# agy-neo

> **Windows x86-64 fork**: See [README.win.md](./README.win.md) for full Windows PE32+ support (all 22 upstream functional & TUI patch groups plus Windows extras), `agy-powerline` integration, and automated upstream sync.

agy-neo patches Google's Antigravity CLI to let conversations grow to **512K tokens** before automatic compaction. The status line shows how much context you've used and when Gemini's prompt cache may expire.

**Requires `agy 1.6.4` on an Apple silicon Mac.** After installation, just run `agy` as usual.

<p align="center">
  <img src="./assets/hero.svg" width="900" alt="A terminal session tracing the spinner code. A four-point star pulses beside Stargazing. The status line shows the Neon model, Git branch, token rate, context use and prompt cache.">
</p>

[Install](#install) · [Context](#context-and-long-inputs) · [Cache](#prompt-cache) · [Status line](#status-line) · [Gateway](#local-gateway) · [Revert](#revert-the-binary) · [Upgrade](#upgrading-to-a-new-agy-release)

## Before you install

The installer backs up Google's executable and signs the patched copy locally. Keep the backup so you can [revert](#revert-the-binary).

- **Tool safety.** The patch turns off a model-based safety check that runs before some tool calls. It also removes the built-in guidelines from the system prompt. Read the [five prompt changes](./templates/v1.6.4/prompt_overrides.json) before using it on a sensitive project.
- **Background requests.** By default, agy resends the prompt to keep Gemini's cache warm while you're idle. These requests can count toward usage. To turn them off for a session, run `AGY_CACHE_KEEPALIVE=off agy`.
- **Updates.** Automatic updates are off. Running `agy update` manually replaces the patched executable. Check that agy-neo supports the new version first.

## Install

You'll need Python 3.12 or later, `jq`, and the Xcode Command Line Tools. Start with Google's unmodified `agy 1.6.4` at `~/.local/bin/agy` or `~/.local/bin/agy-bin`. Run these commands from the repository root.

```sh
python3 patch_agy.py --apply
python3 probe_agy.py doctor
```

For this release, look for **176 sites** and **22/22 groups**. Start `agy` and enter `/context` to check or adjust the active limit. You can then [enable the status line](#status-line).

<details>
<summary>Which files does the installer change?</summary>

| Location | What goes there |
| --- | --- |
| `~/.local/bin/agy` | A [launcher](./hub-wrapper.sh) that reads your preferences and starts `agy-bin`. |
| `~/.local/bin/agy-bin` | The patched executable. The installer keeps the original beside it as `agy-bin.v1.6.4.orig`. |
| `~/.gemini/antigravity-cli/` | The status line script and [agy-neo.conf](./agy-neo.conf). Reapplying preserves your existing preferences. |
| `~/.gemini/config/` | Two [media skills](#images-and-audio) and an audio hook. The installer merges the hook into `hooks.json`. |

Keep the `.orig` file. The patcher uses it for every rebuild and restore. To try the patch on a separate copy, use `python3 patch_agy.py --apply --binary /path/to/copy`. This leaves the installed scripts and settings alone.

</details>

## Context and long inputs

In our Gemini Helium (High) test, the model could hold 1,048,576 tokens. The original CLI set its automatic compaction threshold at 256,000. The patch raises that default to **512,000** and restores an interactive four-tier selector (**256K**, **375K**, **512K**, **700K**) inside both `/model` (`Tab` / `Shift+Tab`) and `/context` (`Tab` / `→` / `←`). The model's capacity stays the same.

| What you want | Command |
| --- | --- |
| Use the current default | `agy` |
| Compact at 800K for one session | `AGY_CLI_AUTO_COMPACT_OVERRIDE=800K agy` |
| Use 80% of the model's capacity for one session | `AGY_CLI_AUTO_COMPACT_OVERRIDE=80% agy` |
| Make 800K the default for future sessions | `python3 patch_agy.py --status --set-window 800K` |
| Use the model's default threshold | `python3 patch_agy.py --status --set-window off` |

You can also edit `AUTO_COMPACT_WINDOW` in `~/.gemini/antigravity-cli/agy-neo.conf`. At launch, `AGY_CLI_AUTO_COMPACT_OVERRIDE` takes precedence over that file. Neither change requires a new patch.

A **single long message** has a separate limit. The patch removes the CLI's 64,000-token cutoff for one message. In a local test, we sent the same 380,000-character message to both builds with a 512K threshold. The original CLI dropped the end of the message. The patched CLI sent it in full.

## Prompt cache

After 4 minutes and 30 seconds of inactivity, agy sends the same prompt again and asks Gemini for at most one output token. If the cache still holds the prompt, the request can extend its lifetime. By default, agy tries up to four times and stops early if the request fails or misses the cache.

This works with Google sign-in and Gemini through the local gateway. The timer skips subagents and custom gateway models such as GPT-6.3 Astra.

To disable refreshes permanently, set `CACHE_KEEPALIVE=off` in `~/.gemini/antigravity-cli/agy-neo.conf`. To allow fewer refreshes, lower `CACHE_MAX_TOUCHES`. The `CACHE_TTL` setting controls the countdown you see. Only the provider knows when the cache actually expires.

## Status line

Merge the `statusLine` entry into `~/.gemini/antigravity-cli/settings.json`. Use a Nerd Font if the icons appear as squares. For window titles, use agy's native `terminalTitle` setting (or `/settings`).

```json
{
  "statusLine": {
    "type": "command",
    "command": "~/.gemini/antigravity-cli/statusline.sh",
    "enabled": true
  }
}
```

In the illustration above, `Ne-high` means Gemini 4 Neon at high effort. The two percentages measure different things.

- **27% context used** means the last request took up just over a quarter of the space available before compaction. The status line counts input tokens reported by the API, including cache reads. The CLI uses a local estimate for `/context`, so the numbers can differ.
- **83% cache hit** means the provider reused 83% of the input tokens on the last request.
- **4.8m ↻** is the estimated cache time left. A number after `↻` counts refreshes. A `✗` means a refresh missed the cache or failed.

### Reading the transcript

The star pulses while the agent works. A `⊹` marks a running tool and a `⋆` marks a completed one. With `/thinking off`, each finished thought folds into a short summary. Use `/thinking on` or `Ctrl+O` to expand it without changing verbosity. The prompt bar and code colors follow your terminal theme.

If you work in several terminals, starting a new `agy` process no longer automatically resumes interrupted conversations. Use `/resume` to pick one up yourself.

## Models and subagents

With Google sign-in, you can use a model from the picker in `invoke_subagent`, `agent.md` or `run_workflow`. For example, choose `Gemini 4 Neon (XHigh)` or use its ID, `gemini-4-neon-xhigh`. The [model reference](./references/subagents-and-models.md) covers tiers and quota differences.

### Local gateway

Plain `agy` uses Google sign-in by default. If you run CLIProxyAPI on `127.0.0.1:5233`, copy the example once and set `CPA_API_KEY` in the new file.

```sh
cp -n agy-gateway.env.example ~/.gemini/agy-gateway.env
chmod 600 ~/.gemini/agy-gateway.env
```

Start a gateway session with `AGY_LOCAL_GATEWAY=on agy`. The launcher also routes `agy --settings '{"modelProvider":"gemini"}'` through the gateway. Set `AGY_LOCAL_GATEWAY=off` to use the direct Gemini API with that selector.

The launcher reads `models.list` from `~/.gemini/config/config.json`. The [example catalog](./gateway_models.example.json) includes Neon, Carbon, Helium and two Astra effort levels. With those entries configured, you can select one directly.

```sh
AGY_LOCAL_GATEWAY=on agy --model 'gpt-6.3-astra(xhigh)'
```

An explicit `--model` takes priority over the model in `--settings`. See the [gateway settings](./agy-gateway.env.example) for background model choices and the [VS Code guide](./references/hub-and-vscode-extension.md) for `--hub` sessions.

## System prompt

In a clean profile, the [five overrides](./templates/v1.6.4/README.md) cut the system instruction from 13,666 to 6,391 characters. All 15 tool definitions stayed the same. Your own rules, skills and MCP servers affect the final size.

The patch also suppresses the Go-generated `<work_efficiently>` prompt section. To inspect the prompt for an empty workspace, run `python3 capture_prompt.py`. It records a request locally and replaces the previous capture under `.cache/system-prompt/`. Keep these files private. If you use `--out`, choose a new directory because the script clears it first.

## Images and audio

The [visual inspection skill](./skills/visual-inspect/SKILL.md) and [audio inspection skill](./skills/audio-inspect/SKILL.md) send media reviews to separate subagents so large attachments stay out of the main conversation.

The [audio hook](./hooks/scripts/audio_read_guard.sh) blocks direct reads of large files, including WAV and FLAC files over 2 MiB and MP3 files over 10 MiB. It suggests an `ffmpeg` command that creates a smaller copy. For browser screenshots, the [MCP example](./mcp_config.example.json) uses WebP and limits width to 1,536 pixels.

## Revert the binary

```sh
python3 patch_agy.py --revert
```

This restores the original binary from the matching backup and signs it locally. The launcher, scripts, preferences, skills and audio hook stay installed. To run Google's original executable directly, use `~/.local/bin/agy-bin.v1.6.4.orig`.

## Upgrading to a new `agy` release

Run `python3 check_agy_update.py` to see if Google has published a newer build. This checkout supports [agy 1.6.4](./templates/v1.6.4/README.md). Wait for a matching patch before installing a newer version.

<details>
<summary>Maintainers · Test a new release on copies</summary>

Download the release into an empty directory. The updater checks the archive against Google's SHA-512 digest. Read the candidate's own changelog, then run the static checks and the loopback rehearsal.

```sh
python3 check_agy_update.py --fetch DIR
DIR/unpacked/antigravity changelog
python3 probe_agy.py doctor --stock DIR/unpacked/antigravity -v
python3 probe_agy.py rehearse --stock DIR/unpacked/antigravity
```

The update checker returns 1 when it finds a newer release, even after a successful download. Both `doctor` and `rehearse` return 1 for a failure or a blocking review and 2 for differences or skipped checks. If no update is available, `rehearse` without `--stock` exits 0 without running the tests. A same-build run can only test the current build. Rehearsal prints the path to its private directory. Use `--dir` to choose its parent.

If the new release lacks a prompt package, rehearsal can copy the previous overrides when the original templates still match. Review the rendered prompts, model requests, screen differences and [changed instructions](./references/context-window-patch.md#5-authoring-pitfalls) before accepting any new shapes.

Install the tested `new/agy` as `~/.local/bin/agy-bin` and the matching `new/agy.v<version>.orig` beside it as `agy-bin.v<version>.orig`. Stage each file in the destination directory and rename it into place. Keep the previous build until you finish verification. Run `python3 patch_agy.py --apply` to rebuild from that backup and sync the scripts. Then run `python3 probe_agy.py doctor` and `python3 probe_agy.py live`.

</details>

## Development

Start with the [maintenance map](./AGENTS.md) to find the code behind a feature. Run `python3 -m unittest discover -s tests -v` for the regression tests.

- [Context limits and binary patching](./references/context-window-patch.md)
- [Spinner and elapsed time](./references/pending-line.md)
- [Terminal colors and typography](./references/tui-styles-and-palette.md)
- [System prompt assembly](./references/system-prompt.md)
- [Gemini consultation server](./consult_gemini_mcp.py)
- [Regenerate the animated illustration](./assets/make_hero.py) with `python3 assets/make_hero.py`.

<details>
<summary>Build the release ZIP</summary>

Run from the release commit. The archive includes tracked files only. Local binaries, settings and prompt captures stay out of it.

```sh
version=v1.6.4
mkdir -p dist
git archive --format=zip --prefix="agy-neo-$version/" --output="dist/agy-neo-$version.zip" HEAD
unzip -tq "dist/agy-neo-$version.zip"
```

</details>

## License

[MIT](./LICENSE). This project is independent of Google.
