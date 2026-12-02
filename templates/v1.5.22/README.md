# `templates/v1.5.22/`: The Whole `agy` v1.5.22 CLI System Prompt

The CLI system prompt, section by section, in the order the model receives it (`agy v1.5.22`). Google's text is not in this repo: `python3 capture_prompt.py --binary ~/.local/bin/agy-bin.v1.5.22.orig` writes the rendered prompt, the tool schemas and every template to `stock/` here, which git ignores. [`system_prompts/`](./system_prompts/) holds only the templates we change, which `patch_agy.py --apply` writes into the binary. `patch_agy.py` uses this directory only for a binary that reports `v1.5.22`.

| # | Section | Source | Status | Chars sent (stock → now) |
| ---: | :--- | :--- | :--- | ---: |
| 1 | `identity` | `identity.tmpl` | Google's, unchanged | 272 |
| 2 | `artifacts` | [`artifacts.tmpl`](./system_prompts/artifacts.tmpl) | **Removed** (empty file; upstream trimmed scratch-files paragraph `3,684 → 3,504`) | 3,504 → 0 |
| 3 | `conversation_transcript` | `conversation_transcript.tmpl` | Google's, unchanged | 441 |
| 4 | `guidelines` | [`guidelines.tmpl`](./system_prompts/guidelines.tmpl) | **Removed** (empty file) | 1,067 → 0 |
| 5 | `work_efficiently` | Go (`mixins.(*WorkEfficientlySection)`) | **Removed** (binary `work-efficiently` group; suppressed in OAuth & Gateway even when `AGY_CLI_WORK_EFFICIENTLY=true`) | 0 / 949 → 0 |
| 6 | `communication_style` | [`communication_style.tmpl`](./system_prompts/communication_style.tmpl) | **Rewritten** (upstream dropped github-markdown line & added `LINT.IfChange`) | 412 → 123 |
| 7 | `slash_commands` | [`slash_commands.tmpl`](./system_prompts/slash_commands.tmpl) | **Removed** (empty file; upstream shortened preamble `1,492 → 1,182`) | 1,182 → 0 |
| 8 | `messaging` | Go | read-only | 851 |
| 9 | `mcp_servers` | Go + your MCP config | read-only | 810 |
| 10 | `subagents` | Go + agent config (upstream dropped duplicate "do not poll" paragraph `2,042 → 1,767`) | read-only | 1,767 |
| 11 | `skills` | [`skills.tmpl`](./system_prompts/skills.tmpl) + skill list | **Rewritten** (upstream dropped the SKILL.md lecture `4,687 → 3,898`; our override further filters `agy-customizations` / `antigravity-guide` and compacts the wording, keeping `conversations`, `run-workflow`, `swarm_monitor`, `swarm_pane`, and user skills) | 3,898 → 2,831 |
| 12 | `user_rules` | Go + your `AGENTS.md` | read-only | 1,774 |
| 13 | `cli_overrides` | Go (forbids `sidecar://` links and desktop UI references) | read-only | 338 |
| 14 | `user_information` | Go + session | read-only | 424 |
| | **Total** | | **13–14 sections → 10 sections** | **17,157 (18,146 w/ `work_efficiently`) → 9,958** |

Upstream `v1.5.22` trims `1,604` chars from the stock system prompt across `artifacts.tmpl`, `communication_style.tmpl`, `slash_commands.tmpl`, `skills.tmpl`, and `<subagents>` (`18,761 → 17,157` chars), updates `step_strings/*` to preserve partial output on `CORTEX_STEP_STATUS_INTERRUPTED`, and adds atomic multi-edit `Edits` support to `edit_file` (`tools.json` `26,567 → 27,091` chars stock across 18 tools; `27,869` chars with `subagent-models` applied). All 5 overridden templates carry over cleanly with refreshed `stock_sha256` digests (`skills.tmpl` override is `881` bytes vs. upstream's shortened `968`-byte slot). The `skills` column above reflects the 3 user skills installed in `~/.gemini/config/skills/` (`audio-inspect`, `visual-inspect`, `vivid-writing`). Our binary `work-efficiently` group (`mixins.(*WorkEfficientlySection).ShouldInclude` → `false`, `prehooks.newWorkEfficientlyReminderHook.func1` → `(nil, nil)`) suppresses both `<work_efficiently>` and the single-tool-turn reminder hook unconditionally across all auth modes and env settings.

`ephemeral_message`, `function_call`, `persistent_context`, `test_funcmap` and `helpers/async_termination_rule` are system prompt templates the CLI never renders; they stay Google's.

## Editing

1. Edit a file in `system_prompts/`. Keep every `{{ }}` action: they are Go `text/template` code that `agy` runs each turn, and the text must fit the original slot (`patch_agy.py` reports the limit).
2. Add or update its `reason` in [`prompt_overrides.json`](./prompt_overrides.json), with the `stock_sha256` of Google's original: `python3 prompt_templates.py <name> --digest --binary ~/.local/bin/agy-bin.v1.5.22.orig`.
3. `python3 patch_agy.py --apply`, then `python3 capture_prompt.py` to see the prompt the model now receives (`.cache/system-prompt/v<ver>/PROMPT.md`; diff it against `stock/PROMPT.md`).

An empty file removes its section; deleting the file and its entry restores Google's. Patching from the clean backup stops unless each changed template's original in the binary still has its `stock_sha256`, and unless every changed file has a `reason`.

After an `agy` upgrade there is no `templates/v<new>/`, so patching stops. `python3 probe_agy.py rehearse` creates it when Google's originals under our changes are unchanged, and otherwise dumps them to `stock/` for review. Diff the old and new `stock/PROMPT.md` as well: an experiment's default can change what the same templates render.
