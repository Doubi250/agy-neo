# `agy` v1.5.25 upgrade notes

The Apple silicon release uses the same Go toolchain as v1.5.24. The existing patch resolves
all 164 sites across 21 groups. Ten status glyph loads moved eight bytes within their functions.
They still load `●` with the same instructions, and the patch still redirects them to `⋆`.
We recorded the new offsets in [`site_shapes.json`](../../site_shapes.json). The resolvers and
wrapper need no changes for standalone mode.

All 16 embedded templates are identical to v1.5.24, so the five [prompt overrides](./prompt_overrides.json)
carry over with the same stock digests. The loopback captures from default and plan modes match
under the same isolated profile. See the [v1.5.24 prompt map](../v1.5.24/README.md) for the sections
and their sources.

The bundled `agy changelog` lists Kitty graphics through tmux, better SSH terminal detection,
live `/theme` previews, and fixes for wrapping and copying terminal text. Cloud projects can edit a
setup script, and ACP clients get `autoReview` metadata. If you set `CLI_GRAPHICS`, rename it to
`AGY_CLI_GRAPHICS`. User and workspace `PreToolUse` hooks now allow a tool call if the hook fails to
execute or returns invalid output. The audio guard already exits successfully with an explicit
`deny` for oversized audio, so it needs no change.

The Go binary also contains an opt-in shared local server. Leave `AGY_ENABLE_SHARED_SERVER` unset
for the tested setup. A running daemon handles its own model requests with the environment it
started with, so a later terminal's gateway and keepalive settings don't reconfigure it. Shared
mode needs its own rehearsal before we can support it.

The signed staged build passed all 14 model request checks, gateway session affinity, cache
keepalive telemetry, 512K auto-compaction, dark-to-light switching, and folded and expanded
thinking views. The terminal snapshots differed only in the chosen activity verb and the
search cursor's foreground color.
