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
        required=("isMonitorEnabled",),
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
            "styleRender",
        ),
        any_of=(),
        resolve=lambda data, pe, funcs, ver, strict: _resolve_palette_and_typography_sites(data, pe, funcs),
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
    ),
    GroupSpec(
        name="command-elbow",
        required=("renderCommandOutput", "renderStyledLines", "renderOutputLines"),
        any_of=(),
        resolve=lambda data, pe, funcs, ver, strict: _resolve_command_elbow_sites(data, pe, funcs),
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
    ),
    GroupSpec(
        name="pending-verbs",
        required=("activityCandidate", "refreshActivityLabel", "halloweenPaint"),
        any_of=(),
        resolve=lambda data, pe, funcs, ver, strict: _resolve_verb_sites(data, pe, funcs),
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
    ),
    GroupSpec(
        name="thought-grouping",
        required=("canUpgradeTrailingThought", "findLastToolGroup", "canMergeConsecutiveThoughts", "isThoughtOnlyGroup"),
        any_of=(),
        resolve=lambda data, pe, funcs, ver, strict: _resolve_thought_grouping_sites(data, pe, funcs),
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
    ),
    GroupSpec(
        name="prompt",
        required=(),
        any_of=(),
        resolve=lambda data, pe, funcs, ver, strict: _resolve_prompt_template_sites(data, pe, ver, strict),
    ),
)

GROUP_REQUIRED_SYMBOLS: dict[str, tuple[str, ...]] = {spec.name: spec.required for spec in GROUP_SPECS}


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


def resolve_patch_sites(
    data: bytes | bytearray, version: str, strict: bool = False
) -> tuple[PatchSite, ...]:
    """Resolve all 22 patch groups in apply order, raising the first failure if any."""
    groups = resolve_site_groups(data, version, strict)
    sites: list[PatchSite] = []
    for result in groups.values():
        if isinstance(result, Exception):
            raise result
        sites.extend(result)
    return tuple(sites)
