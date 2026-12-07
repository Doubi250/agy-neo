"""Declarative resolver registry for all 22 Windows patch groups."""

from __future__ import annotations

from typing import Callable, NamedTuple

from .cortex import (
    _resolve_auto_resume_sites,
    _resolve_auto_update_sites,
    _resolve_context_window_sites,
    _resolve_monitor_sites,
    _resolve_prompt_template_sites,
    _resolve_subagent_model_sites,
    _resolve_tui_brand_sites,
    _resolve_work_efficiently_sites,
)
from .keepalive import _resolve_keepalive_sites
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


GROUP_SPECS: tuple[GroupSpec, ...] = (
    GroupSpec(
        name="context-window",
        required=(
            "GetCheckpointConfig",
            "applyFeatureProviderCheckpointOverrideConfig",
            "getMaxTokensForStep",
            "stepToMessage",
            "autoCompactOverrideSpec",
            "osGetenv",
            "stringsTrimSpace",
        ),
        any_of=(),
        resolve=lambda data, pe, funcs, ver, strict: _resolve_context_window_sites(data, pe, funcs),
    ),
    GroupSpec(
        name="auto-update",
        required=("triggerUpdateShared", "osGetenv"),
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
        required=(),
        any_of=(("isMonitorEnabledCore", "isMonitorEnabled"),),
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
            "halloweenRunningLight",
            "halloweenPaint",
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
        required=("workEfficientlyShouldInclude", "workEfficientlyReminderHook"),
        any_of=(),
        resolve=lambda data, pe, funcs, ver, strict: _resolve_work_efficiently_sites(data, pe, funcs),
    ),
    GroupSpec(
        name="subagent-models",
        required=("populatePlatformModels", "subagentModelsFromAvailable", "mapaccess2Faststr"),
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
            "ccpaGenerate",
            "keepAlivePings",
            "keepAlivesBeforeRequest",
            "trimLastBlock",
            "halloweenInit",
            "osGetenv",
            "scheduleNextPingLocked",
            "mapdeleteFaststr",
            "keepAlivesPing",
            "keepAlivesStopLocked",
            "BuildStatusLineData",
            "buildResponseFromAdminModelList",
        ),
        any_of=((("buildGatewayHTTPRequest",), ("StreamGenerateContentFromGateway", "GenerateContentFromGateway")),),
        resolve=lambda data, pe, funcs, ver, strict: _resolve_keepalive_sites(data, pe, funcs),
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
            out[spec.name] = spec.resolve(data, pe_info, resolved_funcs, version, strict)
        except Exception as exc:
            out[spec.name] = exc
    return out


def plan_patch_groups(
    groups: dict[str, tuple[PatchSite, ...] | Exception],
    *,
    allow_degraded: bool = False,
) -> tuple[tuple[PatchSite, ...], tuple[str, ...], dict[str, str]]:
    """Build an apply plan honoring `core`/`cosmetic` tiers and inter-group dependencies.

    Returns `(sites, applied_group_names, skipped_cosmetic_reasons)`.
    `core` group failures always raise even when `allow_degraded=True`.
    """
    sites: list[PatchSite] = []
    applied: set[str] = set()
    applied_order: list[str] = []
    skipped: dict[str, str] = {}

    for spec in GROUP_SPECS:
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
) -> tuple[tuple[PatchSite, ...], tuple[str, ...], dict[str, str]]:
    """Resolve all patch groups and plan application (optionally skipping broken cosmetic groups)."""
    groups = resolve_site_groups(data, version, strict)
    return plan_patch_groups(groups, allow_degraded=allow_degraded)


def resolve_patch_sites(
    data: bytes | bytearray, version: str, strict: bool = False
) -> tuple[PatchSite, ...]:
    """Resolve all 22 patch groups in apply order, raising the first failure if any."""
    sites, _, _ = resolve_patch_plan(data, version, strict, allow_degraded=False)
    return sites
