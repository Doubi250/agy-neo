"""Declarative resolver registry for all 26 Windows patch groups."""

from __future__ import annotations

from typing import Callable, Iterable, NamedTuple

from agy_patch.registry import GROUP_SPECS as UPSTREAM_GROUP_SPECS

from .cortex import (
    _resolve_auto_resume_sites,
    _resolve_auto_update_sites,
    _resolve_context_window_sites,
    _resolve_monitor_sites,
    _resolve_oauth_custom_models_sites,
    _resolve_prompt_pins_sites,
    _resolve_prompt_template_sites,
    _resolve_subagent_model_sites,
    _resolve_tui_brand_sites,
    _resolve_work_efficiently_sites,
)
from .ctx_ui import _resolve_context_window_ui_sites
from .keepalive import _resolve_keepalive_interval_sites, _resolve_keepalive_sites
from .pe import PEInfo, parse_pe
from .pending import (
    _resolve_elapsed_sites,
    _resolve_spinner_sites,
    _resolve_tool_mark_sites,
    _resolve_verb_sites,
)
from .statusline_refresh import _resolve_statusline_refresh_sites
from .symbols import locate_symbols, require_symbols
from .thoughts import (
    _resolve_cot_sites,
    _resolve_live_thinking_sites,
    _resolve_thought_block_sites,
    _resolve_thought_grouping_sites,
)
from .tui_styles import (
    _resolve_code_theme_sites,
    _resolve_color_scheme_sites,
    _resolve_command_elbow_sites,
    _resolve_palette_and_typography_sites,
)
from .x64 import PatchSite


class GroupSpec(NamedTuple):
    name: str
    required: tuple[str, ...]
    any_of: tuple[tuple[str | tuple[str, ...], ...], ...]
    resolve: Callable[[bytes | bytearray, PEInfo, dict[str, tuple[int, int]], str, bool], tuple[PatchSite, ...]]
    tier: str = "core"  # "core" | "cosmetic"
    depends_on: tuple[str, ...] = ()


_BASE_GROUP_SPECS: tuple[GroupSpec, ...] = (
    GroupSpec(
        name="context-window",
        required=(
            "GetCheckpointConfig",
            "applyFeatureProviderCheckpointOverrideConfig",
            "applyCheckpointExperimentOverride",
            "getConfigFromFeatureProvider",
            "mergeConfigsDedup",
            "checkpointMaxTokenLimit",
            "getMaxTokensForStep",
            "stepToMessage",
            "autoCompactOverrideSpec",
            "halloweenInit",
            "halloweenRenderLogoWith",
            "isAsyncSafePoint",
            "unwinderResolveInternal",
            "osGetenv",
            "stringsTrimSpace",
        ),
        any_of=(),
        resolve=lambda data, pe, funcs, ver, strict: _resolve_context_window_sites(data, pe, funcs),
    ),
    GroupSpec(
        name="context-window-ui",
        required=(
            "halloweenInit",
            "halloweenRenderLogoWith",
            "autoCompactOverrideSpec",
            "selectorUpdate",
            "overrideNote",
            "contextUpdate",
            "contextFooter",
            "scrollPanelHandleScroll",
            "serverBackendContextWindow",
        ),
        any_of=(),
        resolve=lambda data, pe, funcs, ver, strict: _resolve_context_window_ui_sites(data, pe, funcs),
        tier="cosmetic",
        depends_on=("context-window",),
    ),
    GroupSpec(
        name="auto-update",
        required=("triggerUpdateShared", "envIsOnOrDefault"),
        any_of=(),
        resolve=lambda data, pe, funcs, ver, strict: _resolve_auto_update_sites(data, pe, funcs),
    ),
    GroupSpec(
        name="auto-resume",
        required=("interruptedConversationIDs",),
        any_of=(),
        resolve=lambda data, pe, funcs, ver, strict: _resolve_auto_resume_sites(data, pe, funcs),
    ),
    GroupSpec(
        name="tool-monitors",
        required=("isMonitorEnabledCore",),
        any_of=(),
        resolve=lambda data, pe, funcs, ver, strict: _resolve_monitor_sites(data, pe, funcs),
    ),
    GroupSpec(
        name="palette-typography",
        required=(
            "typesInit",
            "resolveStyles",
            "lipglossColor",
            "halloweenInit",
            "halloweenPaint",
            "renderUserPrompt",
            "StickyPrompt",
            "pinHeader",
            "stickyPromptItem",
            "stickyPromptAt",
            "SetTerminalBackground",
            "RerenderAll",
            "glamourStyle",
            "stringsRepeat",
            "stringsJoin",
            "concatstring2",
            "concatstring3",
            "styleRender",
        ),
        any_of=(),
        resolve=lambda data, pe, funcs, ver, strict: _resolve_palette_and_typography_sites(data, pe, funcs),
        tier="cosmetic",
    ),
    GroupSpec(
        name="color-scheme",
        required=(
            "rendererStart",
            "rendererClose",
            "rendererFlush",
            "RequestBackgroundColor",
            "translateInputEvent",
            "halloweenPaint",
        ),
        any_of=(),
        resolve=lambda data, pe, funcs, ver, strict: _resolve_color_scheme_sites(data, pe, funcs),
        tier="cosmetic",
        depends_on=("palette-typography",),
    ),
    GroupSpec(
        name="code-theme",
        required=(
            "halloweenInit",
            "halloweenPaint",
            "codeBlockRender",
            "quickHighlight",
            "highlightCode",
            "sharedStyles",
            "newMarkdownInputs",
            "markdownCacheRender",
        ),
        any_of=(),
        resolve=lambda data, pe, funcs, ver, strict: _resolve_code_theme_sites(data, pe, funcs),
        tier="cosmetic",
        depends_on=("palette-typography",),
    ),
    GroupSpec(
        name="command-elbow",
        required=("renderCommandOutput", "renderStyledLines", "renderOutputLines"),
        any_of=(),
        resolve=lambda data, pe, funcs, ver, strict: _resolve_command_elbow_sites(data, pe, funcs),
        tier="cosmetic",
    ),
    GroupSpec(
        name="spinner",
        required=(
            "pendingLineLayout",
            "halloweenInit",
            "halloweenInit0",
            "halloweenInit1",
            "halloweenRunningLight",
            "halloweenPaint",
            "isAsyncSafePoint",
            "unwinderResolveInternal",
            "themeRegister",
            "lipglossColor",
            "renderPendingLight",
            "themerenderRunningLight",
            "themeRunningLightAt",
            "runningLightWindow",
            "populateLayout",
            "pendingDecoration",
            "refreshActivityLabel",
            "concatstring2",
            "concatstring3",
        ),
        any_of=(),
        resolve=lambda data, pe, funcs, ver, strict: _resolve_spinner_sites(data, pe, funcs),
        tier="cosmetic",
    ),
    GroupSpec(
        name="pending-verbs",
        required=("activityCandidate", "refreshActivityLabel", "halloweenPaint"),
        any_of=(),
        resolve=lambda data, pe, funcs, ver, strict: _resolve_verb_sites(data, pe, funcs),
        tier="cosmetic",
        depends_on=("spinner",),
    ),
    GroupSpec(
        name="pending-line",
        required=(
            "pendingLineLayout",
            "activityCandidate",
            "refreshActivityLabel",
            "compactingLabel",
            "agentStateLabel",
            "fmtDuration",
            "stringsRepeat",
            "timeSub",
            "timeSince",
            "convT64",
            "convTstring",
            "messageListViewportHeight",
            "managerStore",
            "currentModelLabel",
            "halloweenPaint",
        ),
        any_of=(),
        resolve=lambda data, pe, funcs, ver, strict: _resolve_elapsed_sites(data, pe, funcs),
        tier="cosmetic",
        depends_on=("spinner",),
    ),
    GroupSpec(
        name="tool-marks",
        required=(
            "halloweenPaint",
            "markTool",
            "markStatus",
            "markRunningDot",
            "markTask",
            "markSubagent",
            "markBackground",
            "markMilestone",
            "markWorkflowAgent",
            "markWorkflowCall",
            "markWorkflow",
        ),
        any_of=(),
        resolve=lambda data, pe, funcs, ver, strict: _resolve_tool_mark_sites(data, pe, funcs),
        tier="cosmetic",
        depends_on=("spinner",),
    ),
    GroupSpec(
        name="thought-grouping",
        required=("canUpgradeTrailingThought", "findLastToolGroup", "canMergeConsecutiveThoughts", "isThoughtOnlyGroup"),
        any_of=(),
        resolve=lambda data, pe, funcs, ver, strict: _resolve_thought_grouping_sites(data, pe, funcs),
        tier="cosmetic",
    ),
    GroupSpec(
        name="cot-rendering",
        required=(
            "halloweenPaint",
            "halloweenInit",
            "stepContent",
            "thoughtBodyRows",
            "stripMarkdownFormatting",
            "concatstring2",
            "stringsReplace",
            "styleRender",
        ),
        any_of=(),
        resolve=lambda data, pe, funcs, ver, strict: _resolve_cot_sites(data, pe, funcs),
        tier="cosmetic",
        depends_on=("spinner",),
    ),
    GroupSpec(
        name="live-thinking",
        required=(
            "dripFlush",
            "cutAtRuneBoundary",
            "logCtxlogf",
            "stepContent",
            "RenderRunningLight",
            "styleRender",
            "concatstring2",
            "activityCandidate",
            "isInFlightThinkingOnly",
        ),
        any_of=(),
        resolve=lambda data, pe, funcs, ver, strict: _resolve_live_thinking_sites(data, pe, funcs),
        tier="cosmetic",
    ),
    GroupSpec(
        name="thought-block",
        required=(
            "stepContent",
            "stringsJoin",
            "concatstring3",
            "fmtSprintf",
            "concatstring2",
            "collapsedThinkingSnippet",
            "fmtDuration",
            "stringsTrimSpace",
            "stripMarkdownFormatting",
            "collapseWhitespace",
            "fitDetailText",
        ),
        any_of=(),
        resolve=lambda data, pe, funcs, ver, strict: _resolve_thought_block_sites(data, pe, funcs),
        tier="cosmetic",
        depends_on=("cot-rendering",),
    ),
    GroupSpec(
        name="work-efficiently",
        required=("workEfficientlyShouldInclude", "prehooksInit", "prehooksDeprecatedEmptyHook"),
        any_of=(),
        resolve=lambda data, pe, funcs, ver, strict: _resolve_work_efficiently_sites(data, pe, funcs),
    ),
    GroupSpec(
        name="subagent-models",
        required=("populatePlatformModels", "mapaccess2Faststr", "subagentModelsFromAvailableLower"),
        any_of=(),
        resolve=lambda data, pe, funcs, ver, strict: _resolve_subagent_model_sites(data, pe, funcs),
    ),
    GroupSpec(
        name="statusline-refresh",
        required=("userInputLoop", "triggerStatusLineUpdate", "StatusLineRunnerRun", "timeSince"),
        any_of=(),
        resolve=lambda data, pe, funcs, ver, strict: _resolve_statusline_refresh_sites(data, pe, funcs),
    ),
    GroupSpec(
        name="cache-keepalive",
        required=(
            "setToolResultRoleToUser",
            "buildGatewayHTTPRequest",
            "ccpaGenerate",
            "keepAlivePings",
            "trimLastBlock",
            "halloweenInit",
            "osGetenv",
            "BuildStatusLineData",
            "buildResponseFromAdminModelList",
            "keepAliveSessionStartRequest",
            "keepAliveSessionScheduleNextPingLocked",
            "keepAliveSessionPing",
            "keepAliveSessionStopLocked",
            "keepAliveTrajectoryID",
        ),
        any_of=(),
        resolve=lambda data, pe, funcs, ver, strict: _resolve_keepalive_sites(data, pe, funcs),
    ),
    GroupSpec(
        name="keepalive-interval",
        required=("keepAliveSessionScheduleNextPingLocked",),
        any_of=(),
        resolve=lambda data, pe, funcs, ver, strict: _resolve_keepalive_interval_sites(data, pe, funcs),
        tier="cosmetic",
        depends_on=("cache-keepalive",),
    ),
    GroupSpec(
        name="prompt-pins",
        required=("promptPinsLookupOrPin",),
        any_of=(),
        resolve=lambda data, pe, funcs, ver, strict: _resolve_prompt_pins_sites(data, pe, funcs),
        tier="cosmetic",
    ),
    GroupSpec(
        name="oauth-custom-models",
        required=(
            "CustomModelsEnabled",
            "appendCustomModels",
            "ResolveModel",
            "AllowCustomModels",
            "hubCustomModelsWatch",
        ),
        any_of=(),
        resolve=lambda data, pe, funcs, ver, strict: _resolve_oauth_custom_models_sites(data, pe, funcs),
        tier="cosmetic",
    ),
    GroupSpec(
        name="tui-brand",
        required=("BannerWithInfo",),
        any_of=(),
        resolve=lambda data, pe, funcs, ver, strict: _resolve_tui_brand_sites(data, pe, funcs),
        tier="cosmetic",
    ),
    GroupSpec(
        name="prompt",
        required=(),
        any_of=(),
        resolve=lambda data, pe, funcs, ver, strict: _resolve_prompt_template_sites(data, pe, ver, strict),
    ),
)

def inherit_upstream_symbol_aliases(
    win_specs: tuple[GroupSpec, ...],
    upstream_specs: tuple[object, ...],
) -> tuple[tuple[GroupSpec, ...], dict[str, tuple[tuple[str, ...], ...]]]:
    """Inherit single-symbol `any_of` alias tuples from upstream `GROUP_SPECS` when they overlap a Windows group."""
    up_aliases_by_group: dict[str, list[tuple[str, ...]]] = {}
    for uspec in upstream_specs:
        uname = getattr(uspec, "name", "")
        uany = getattr(uspec, "any_of", ())
        single_tuples = [
            alts
            for alts in uany
            if isinstance(alts, tuple) and len(alts) >= 2 and all(isinstance(k, str) for k in alts)
        ]
        if uname and single_tuples:
            up_aliases_by_group[uname] = single_tuples

    enriched: list[GroupSpec] = []
    alias_map: dict[str, tuple[tuple[str, ...], ...]] = {}
    for spec in win_specs:
        up_list = up_aliases_by_group.get(spec.name, ())
        if not up_list:
            enriched.append(spec)
            continue

        new_req = list(spec.required)
        new_any: list[tuple[str | tuple[str, ...], ...]] = list(spec.any_of)
        group_aliases: list[tuple[str, ...]] = []
        changed = False

        for up_alts in up_list:
            up_set = set(up_alts)
            hit_req = any(k in up_set for k in new_req)
            matched_indices = [
                idx
                for idx, entry in enumerate(new_any)
                if isinstance(entry, tuple)
                and all(isinstance(k, str) for k in entry)
                and any(k in up_set for k in entry)
            ]
            if not hit_req and not matched_indices:
                continue

            if hit_req:
                new_req = [k for k in new_req if k not in up_set]

            existing_keys: list[str] = []
            for idx in matched_indices:
                for k in new_any[idx]:
                    if isinstance(k, str):
                        existing_keys.append(k)
            merged = tuple(dict.fromkeys((*up_alts, *existing_keys)))
            if matched_indices:
                first_idx = matched_indices[0]
                for idx in reversed(matched_indices[1:]):
                    new_any.pop(idx)
                new_any[first_idx] = merged
            else:
                new_any.append(merged)
            group_aliases.append(merged)
            changed = True

        if changed:
            enriched.append(spec._replace(required=tuple(new_req), any_of=tuple(new_any)))
        else:
            enriched.append(spec)
        if group_aliases:
            alias_map[spec.name] = tuple(group_aliases)

    return tuple(enriched), alias_map


def apply_symbol_aliases(
    win_spec: GroupSpec,
    resolved_funcs: dict[str, tuple[int, int]],
    alias_groups: tuple[tuple[str, ...], ...],
) -> dict[str, tuple[int, int]]:
    """Bind missing Windows-native symbol keys when an inherited upstream alias resolved instead."""
    if not alias_groups:
        return resolved_funcs

    native_req = set(win_spec.required)
    native_any_keys = {
        k
        for g in win_spec.any_of
        if isinstance(g, tuple) and all(isinstance(x, str) for x in g)
        for k in g
    }
    effective: dict[str, tuple[int, int]] | None = None

    for alts in alias_groups:
        present = next((k for k in alts if k in resolved_funcs), None)
        if present is None:
            continue
        native_overlap = [k for k in alts if k in native_req or k in native_any_keys]
        need_bind = any(k in native_req and k not in resolved_funcs for k in alts) or (
            bool(native_overlap) and not any(k in resolved_funcs for k in native_overlap)
        )
        if not need_bind:
            continue
        if effective is None:
            effective = dict(resolved_funcs)
        val = resolved_funcs[present]
        for k in alts:
            if k not in effective:
                effective[k] = val

    return resolved_funcs if effective is None else effective


GROUP_SPECS, GROUP_SYMBOL_ALIASES = inherit_upstream_symbol_aliases(_BASE_GROUP_SPECS, UPSTREAM_GROUP_SPECS)
_BASE_SPEC_MAP: dict[str, GroupSpec] = {spec.name: spec for spec in _BASE_GROUP_SPECS}
GROUP_REQUIRED_SYMBOLS: dict[str, tuple[str, ...]] = {spec.name: spec.required for spec in GROUP_SPECS}
GROUP_SPEC_MAP: dict[str, GroupSpec] = {spec.name: spec for spec in GROUP_SPECS}


def resolve_site_groups(
    data: bytes | bytearray,
    version: str,
    strict: bool = False,
    *,
    pe: PEInfo | None = None,
    funcs: dict[str, tuple[int, int]] | None = None,
) -> dict[str, tuple[PatchSite, ...] | Exception]:
    """Run every resolver group in isolation, returning sites or the exception raised."""
    pe_info = parse_pe(data) if pe is None else pe
    resolved_funcs = locate_symbols(data, pe_info) if funcs is None else funcs
    out: dict[str, tuple[PatchSite, ...] | Exception] = {}
    for spec in GROUP_SPECS:
        try:
            require_symbols(resolved_funcs, spec.required, spec.any_of)
            effective_funcs = apply_symbol_aliases(
                _BASE_SPEC_MAP[spec.name],
                resolved_funcs,
                GROUP_SYMBOL_ALIASES.get(spec.name, ()),
            )
            out[spec.name] = spec.resolve(data, pe_info, effective_funcs, version, strict)
        except Exception as exc:
            out[spec.name] = exc
    return out


def plan_patch_groups(
    groups: dict[str, tuple[PatchSite, ...] | Exception],
    *,
    allow_degraded: bool = False,
    excluded_groups: Iterable[str] = (),
) -> tuple[tuple[PatchSite, ...], tuple[str, ...], dict[str, str]]:
    """Build an apply plan honoring `core`/`cosmetic` tiers, exclusions, and inter-group dependencies.

    Returns `(sites, applied_group_names, skipped_reasons)`.
    `core` group failures always raise even when `allow_degraded=True`.
    """
    excluded = {g.strip() for g in excluded_groups if g and g.strip()}
    sites: list[PatchSite] = []
    applied: set[str] = set()
    applied_order: list[str] = []
    skipped: dict[str, str] = {}

    for spec in GROUP_SPECS:
        if spec.name in excluded:
            skipped[spec.name] = "excluded by user option"
            continue
        excluded_dep = next((dep for dep in spec.depends_on if dep in excluded), None)
        if excluded_dep is not None:
            skipped[spec.name] = f"skipped because dependency `{excluded_dep}` is excluded"
            continue
        missing_dep = next((dep for dep in spec.depends_on if dep not in applied), None)
        res = groups.get(spec.name)
        err: Exception | None = None
        if missing_dep is not None:
            err = RuntimeError(f"{spec.name}: skipped because dependency `{missing_dep}` failed")
        elif res is None:
            err = RuntimeError(f"{spec.name}: missing resolver output")
        elif isinstance(res, Exception):
            err = res

        if err is not None:
            if spec.tier == "core" or not allow_degraded:
                raise err
            skipped[spec.name] = str(err)
            continue

        assert not isinstance(res, Exception) and res is not None
        sites.extend(res)
        applied.add(spec.name)
        applied_order.append(spec.name)

    return tuple(sites), tuple(applied_order), skipped


def resolve_patch_plan(
    data: bytes | bytearray,
    version: str,
    strict: bool = False,
    *,
    allow_degraded: bool = False,
    excluded_groups: Iterable[str] = (),
) -> tuple[tuple[PatchSite, ...], tuple[str, ...], dict[str, str]]:
    """Resolve all patch groups and plan application (optionally skipping broken cosmetic or excluded groups)."""
    groups = resolve_site_groups(data, version, strict)
    return plan_patch_groups(groups, allow_degraded=allow_degraded, excluded_groups=excluded_groups)


def resolve_patch_sites(
    data: bytes | bytearray, version: str, strict: bool = False, *, excluded_groups: Iterable[str] = ()
) -> tuple[PatchSite, ...]:
    """Resolve active Windows patch groups in apply order, raising the first failure if any."""
    sites, _, _ = resolve_patch_plan(
        data, version, strict, allow_degraded=False, excluded_groups=excluded_groups
    )
    return sites
