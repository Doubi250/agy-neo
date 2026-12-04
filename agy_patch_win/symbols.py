"""Go `pclntab` symbol resolution with per-group isolation for Windows PE32+ binaries."""

from __future__ import annotations

import hashlib
import struct
from collections.abc import Iterable

from .paths import load_meta_cache, save_meta_cache
from .pe import PEInfo

TARGET_SYMBOLS: dict[str, str] = {
    "BuildStatusLineData": "google3/third_party/jetski/cli/store/store.BuildStatusLineData",
    "userInputLoop": "google3/third_party/jetski/cli/store/store.(*Manager).userInputLoop",
    "triggerStatusLineUpdate": "google3/third_party/jetski/cli/store/store.(*Manager).triggerStatusLineUpdate",
    "StatusLineRunnerRun": "google3/third_party/jetski/cli/store/store.(*StatusLineRunner).Run",
    "GetCheckpointConfig": "google3/third_party/jetski/cortex/utils/utils.GetCheckpointConfig",
    "applyFeatureProviderCheckpointOverrideConfig": "google3/third_party/jetski/cortex/config/config.applyFeatureProviderCheckpointOverrideConfig",
    "getMaxTokensForStep": "google3/third_party/jetski/cortex/chatconverters/chatconverters.(*TrajectoryChatConverter).getMaxTokensForStep",
    "stepToMessage": "google3/third_party/oneharness/internal/core/serializers/serializers.DefaultSerializer.stepToMessage",
    "autoCompactOverrideSpec": "google3/third_party/jetski/cli/store/store.AutoCompactOverrideSpec",
    "triggerUpdateShared": "google3/third_party/jetski/cli/updater/updater.triggerUpdateShared",
    "interruptedConversationIDs": "google3/third_party/jetski/language_server/jetbox_summaries_store/jetbox_summaries_store.(*Store).InterruptedConversationIDs",
    "isMonitorEnabled": "google3/gdm/security/agi_control/agent_monitoring/monitors/go/agent_monitoring.isMonitorEnabled",
    "workEfficientlyShouldInclude": "google3/third_party/jetski/cortex/mixins/mixins.(*WorkEfficientlySection).ShouldInclude",
    "workEfficientlyReminderHook": "google3/third_party/jetski/cortex/core/prehooks/prehooks.newWorkEfficientlyReminderHook.func1",
    "populatePlatformModels": "google3/third_party/jetski/cortex/cortex.(*CascadeManager).populatePlatformModels",
    "subagentModelsFromAvailable": "google3/third_party/jetski/cortex/modelutils/modelutils.SubagentModelsFromAvailableModels",
    "setToolResultRoleToUser": "google3/third_party/jetski/language_server/code_assist_client/codeassistclient.setToolResultRoleToUser",
    "ccpaGenerate": "google3/third_party/jetski/language_server/modelapiccpa/modelapiccpa.(*Client).Generate",
    "keepAlivePings": "google3/third_party/jetski/language_server/modelapiccpa/modelapiccpa.keepAlivePings",
    "keepAlivesBeforeRequest": "google3/third_party/jetski/language_server/modelapiccpa/modelapiccpa.(*keepAlives).beforeRequest",
    "trimLastBlock": "google3/third_party/jetski/language_server/modelapiccpa/modelapiccpa.trimLastBlock",
    "scheduleNextPingLocked": "google3/third_party/jetski/language_server/modelapiccpa/modelapiccpa.(*keepAlives).scheduleNextPingLocked",
    "keepAlivesPing": "google3/third_party/jetski/language_server/modelapiccpa/modelapiccpa.(*keepAlives).ping",
    "keepAlivesStopLocked": "google3/third_party/jetski/language_server/modelapiccpa/modelapiccpa.(*keepAlives).stopLocked",
    "buildResponseFromAdminModelList": "google3/third_party/jetski/gateway/gateway.buildResponseFromAdminModelList",
    "BannerWithInfo": "google3/third_party/jetski/cli/render/render.BannerWithInfo",
    "halloweenInit": "google3/third_party/jetski/cli/theme/halloween/halloween.init",
    "halloweenInit0": "google3/third_party/jetski/cli/theme/halloween/halloween.init.0",
    "halloweenRunningLight": "google3/third_party/jetski/cli/theme/halloween/halloween.halloween.RunningLight",
    "halloweenPaint": "google3/third_party/jetski/cli/theme/halloween/halloween.paint",
    "themeRegister": "google3/third_party/jetski/cli/theme/theme.Register",
    "lipglossColor": "google3/third_party/golang/charm_land/lipgloss/v/v2/lipgloss.Color",
    "renderCommandOutput": "google3/third_party/jetski/cli/render/render.renderCommandOutput",
    "renderStyledLines": "google3/third_party/jetski/cli/render/render.renderStyledLines",
    "renderOutputLines": "google3/third_party/jetski/cli/render/render.renderOutputLines",
    "renderPendingLight": "google3/third_party/jetski/cli/model/model.(*ConversationModel).renderPendingLight",
    "themerenderRunningLight": "google3/third_party/jetski/cli/theme/themerender/themerender.RunningLight",
    "themeRunningLightAt": "google3/third_party/jetski/cli/theme/themerender/themerender.runningLightAt",
    "runningLightWindow": "google3/third_party/jetski/cli/render/render.RunningLightWindow",
    "populateLayout": "google3/third_party/jetski/cli/model/model.(*ConversationModel).populateLayout",
    "pendingDecoration": "google3/third_party/jetski/cli/model/model.(*ConversationModel).pendingDecoration",
    "messageListViewportHeight": "google3/third_party/jetski/cli/model/model.(*ConversationModel).messageListViewportHeight",
    "managerStore": "google3/third_party/jetski/cli/store/store.(*Manager).Store",
    "currentModelLabel": "google3/third_party/jetski/cli/store/store.(*Manager).currentModelLabel",
    "activityCandidate": "google3/third_party/jetski/cli/model/model.(*ConversationModel).activityCandidate",
    "refreshActivityLabel": "google3/third_party/jetski/cli/model/model.(*ConversationModel).refreshActivityLabel",
    "compactingLabel": "google3/third_party/jetski/cli/model/model.compactingLabel",
    "agentStateLabel": "google3/third_party/jetski/cli/model/model.AgentState.Label",
    "fmtDuration": "google3/third_party/jetski/cli/render/render.fmtDuration",
    "stringsRepeat": "strings.Repeat",
    "concatstring2": "runtime.concatstring2",
    "concatstring3": "runtime.concatstring3",
    "timeSub": "time.Time.Sub",
    "convT64": "runtime.convT64",
    "convTstring": "runtime.convTstring",
    "markTool": "google3/third_party/jetski/cli/render/render.toolMarker",
    "markStatus": "google3/third_party/jetski/cli/render/render.statusMarker",
    "markRunningDot": "google3/third_party/jetski/cli/render/render.RunningDot",
    "markTask": "google3/third_party/jetski/cli/render/render.StatusMarker",
    "markSubagent": "google3/third_party/jetski/cli/render/render.RenderSubagentItem",
    "markBackground": "google3/third_party/jetski/cli/render/render.RenderBackgroundCommandOutput",
    "markMilestone": "google3/third_party/jetski/cli/render/render.semanticMilestoneLines",
    "markWorkflowAgent": "google3/third_party/jetski/cli/render/render.workflowAgentRow",
    "markWorkflowCall": "google3/third_party/jetski/cli/render/render.workflowCallRow",
    "markWorkflow": "google3/third_party/jetski/cli/render/render.workflowMarker",
    "osGetenv": "os.Getenv",
    "stringsTrimSpace": "strings.TrimSpace",
    "mapaccess2Faststr": "runtime.mapaccess2_faststr",
    "mapdeleteFaststr": "runtime.mapdelete_faststr",
    "timeSince": "time.Since",
    "stepContent": "google3/third_party/jetski/cli/render/render.stepContent",
    "thoughtBodyRows": "google3/third_party/jetski/cli/render/render.thoughtBodyRows",
    "stripMarkdownFormatting": "google3/third_party/jetski/cli/render/render.stripMarkdownFormatting",
    "collapseWhitespace": "google3/third_party/jetski/cli/render/render.collapseWhitespace",
    "dripFlush": "google3/third_party/jetski/cli/store/store.(*textDrip).flush",
    "cutAtRuneBoundary": "google3/third_party/jetski/cli/store/store.cutAtRuneBoundary",
    "logCtxlogf": "google3/base/go/log.ctxlogf",
    "RenderRunningLight": "google3/third_party/jetski/cli/render/render.RenderRunningLight",
    "isInFlightThinkingOnly": "google3/third_party/jetski/cli/render/render.isInFlightThinkingOnly",
    "canUpgradeTrailingThought": "google3/third_party/jetski/cli/store/store.canUpgradeTrailingThoughtToToolGroup",
    "findLastToolGroup": "google3/third_party/jetski/cli/store/store.findLastToolGroupAbsIdx",
    "canMergeConsecutiveThoughts": "google3/third_party/jetski/cli/store/store.canMergeConsecutiveThoughts",
    "isThoughtOnlyGroup": "google3/third_party/jetski/cli/store/store.isThoughtOnlyGroup",
    "collapsedThinkingSnippet": "google3/third_party/jetski/cli/render/render.collapsedThinkingSnippet",
    "fitDetailText": "google3/third_party/jetski/cli/render/render.fitDetailText",
    "stringsLastIndex": "strings.LastIndex",
    "stringsReplace": "strings.Replace",
    "stringsJoin": "strings.Join",
    "fmtSprintf": "fmt.Sprintf",
    "styleRender": "google3/third_party/golang/charm_land/lipgloss/v/v2/lipgloss.Style.Render",
    "typesInit": "google3/third_party/jetski/cli/types/types.init",
    "resolveStyles": "google3/third_party/jetski/cli/render/render.resolveStyles",
    "renderUserPrompt": "google3/third_party/jetski/cli/render/render.renderUserPrompt",
    "StickyPrompt": "google3/third_party/jetski/cli/render/render.StickyPrompt",
    "pinHeader": "google3/third_party/jetski/cli/model/model.(*ConversationModel).pinHeader",
    "stickyPromptItem": "google3/third_party/jetski/cli/model/model.(*ConversationModel).stickyPromptItem",
    "stickyPromptAt": "google3/third_party/jetski/cli/model/model.(*ConversationModel).stickyPromptAt",
    "SetTerminalBackground": "google3/third_party/jetski/cli/store/store.(*Manager).SetTerminalBackground",
    "RerenderAll": "google3/third_party/jetski/cli/store/store.(*Manager).RerenderAll",
    "glamourStyle": "google3/third_party/jetski/cli/render/render.glamourStyle",
    "rendererStart": "google3/third_party/golang/charm_land/bubbletea/v/v2/tea.(*cursedRenderer).start",
    "rendererClose": "google3/third_party/golang/charm_land/bubbletea/v/v2/tea.(*cursedRenderer).close",
    "rendererFlush": "google3/third_party/golang/charm_land/bubbletea/v/v2/tea.(*cursedRenderer).flush",
    "RequestBackgroundColor": "google3/third_party/golang/charm_land/bubbletea/v/v2/tea.RequestBackgroundColor",
    "translateInputEvent": "google3/third_party/golang/charm_land/bubbletea/v/v2/tea.(*Program).translateInputEvent",
    "codeBlockRender": "google3/third_party/golang/charm_land/glamour/v/v2/ansi/ansi.(*CodeBlockElement).Render",
    "quickHighlight": "google3/third_party/golang/github_com/alecthomas/chroma/v/v2/quick/quick.Highlight",
    "highlightCode": "google3/third_party/jetski/cli/render/render.HighlightCode",
    "sharedStyles": "google3/third_party/jetski/cli/render/render.SharedStyles",
    "newMarkdownInputs": "google3/third_party/jetski/cli/render/render.newMarkdownInputs",
    "markdownCacheRender": "google3/third_party/jetski/cli/render/render.(*markdownCache).render",
}

OPTIONAL_SYMBOLS: dict[str, str] = {
    "buildGatewayHTTPRequest": "google3/third_party/jetski/language_server/code_assist_client/codeassistclient.(*CodeAssistClient).buildGatewayHTTPRequest",
    "StreamGenerateContentFromGateway": "google3/third_party/jetski/language_server/code_assist_client/codeassistclient.(*CodeAssistClient).StreamGenerateContentFromGateway",
    "GenerateContentFromGateway": "google3/third_party/jetski/language_server/code_assist_client/codeassistclient.(*CodeAssistClient).GenerateContentFromGateway",
    "pendingLineLayout": "google3/third_party/jetski/cli/model/model.(*ConversationModel).pendingLineLayout",
    "fitPendingLabel": "google3/third_party/jetski/cli/model/model.fitPendingLabel",
    "activityPhaseTimerElapsed": "google3/third_party/jetski/cli/model/model.(*activityPhaseTimer).elapsed",
    "markStepRow": "google3/third_party/jetski/cli/model/model.renderStepRow",
    "markSwarmRow": "google3/third_party/jetski/cli/swarm/swarm.StatusRow",
    "glamourStyleForScheme": "google3/third_party/jetski/cli/render/render.glamourStyleForScheme",
}


def all_known_symbols() -> dict[str, str]:
    """Combined lookup dictionary of every symbol recognized by Windows resolvers."""
    return {**TARGET_SYMBOLS, **OPTIONAL_SYMBOLS}


def locate_symbols(data: bytes | bytearray, pe: PEInfo) -> dict[str, tuple[int, int]]:
    """Parse Go `pclntab` once and return `{key: (start_off, end_off)}` in file offsets."""
    all_syms = all_known_symbols()
    sym_sig = hashlib.blake2b(repr(sorted(all_syms.items())).encode(), digest_size=4).hexdigest()
    hdr_key = f"win:{len(data)}:{hashlib.blake2b(bytes(data[:4096]), digest_size=8).hexdigest()}:{sym_sig}"
    cache = load_meta_cache()
    cached = cache.get("pclntab", {}).get(hdr_key)
    all_keys = set(all_syms)
    if isinstance(cached, dict) and set(cached) == all_keys:
        return {k: (v[0], v[1]) for k, v in cached.items() if v is not None}

    reverse_map = {sym.encode("utf-8"): key for key, sym in all_syms.items()}
    found: dict[str, tuple[int, int]] = {}
    ftab = pe.functab_base
    fnames = pe.funcname_base
    text_sec = pe.section(".text")
    text_va_base = pe.text_va
    text_off_delta = text_sec.raw_ptr - text_sec.va

    for i in range(pe.nfunc):
        entry_off, info_off = struct.unpack_from("<II", data, ftab + i * 8)
        name_rel = struct.unpack_from("<i", data, ftab + info_off + 4)[0]
        n_start = fnames + name_rel
        n_end = data.find(b"\x00", n_start)
        key = reverse_map.get(bytes(data[n_start:n_end]))
        if key is not None:
            next_entry_off = struct.unpack_from("<I", data, ftab + (i + 1) * 8)[0]
            start_off = text_va_base + entry_off + text_off_delta
            end_off = text_va_base + next_entry_off + text_off_delta
            found[key] = (start_off, end_off)
            if len(found) == len(reverse_map):
                break

    cache.setdefault("pclntab", {})[hdr_key] = {
        k: ([found[k][0], found[k][1]] if k in found else None) for k in all_keys
    }
    save_meta_cache(cache)
    return found


def require_symbols(
    funcs: dict[str, tuple[int, int]],
    required: tuple[str, ...] = (),
    any_of: tuple[tuple[str | tuple[str, ...], ...], ...] = (),
) -> None:
    """Validate that a resolver group's required symbols are present."""
    missing = [k for k in required if k not in funcs]
    for variants in any_of:
        satisfied = False
        for alt in variants:
            keys = (alt,) if isinstance(alt, str) else alt
            if all(k in funcs for k in keys):
                satisfied = True
                break
        if not satisfied:
            desc = " | ".join(v if isinstance(v, str) else "+".join(v) for v in variants)
            missing.append(f"({desc})")
    if missing:
        raise RuntimeError(f"Missing required Go symbol(s): {', '.join(missing)}")


def locate_target_functions(
    data: bytes | bytearray, pe: PEInfo, required: Iterable[str] | None = None
) -> dict[str, tuple[int, int]]:
    """Locate symbols and assert `required` are all present."""
    found = locate_symbols(data, pe)
    need = set(TARGET_SYMBOLS) if required is None else set(required)
    missing = sorted(need - set(found))
    if missing:
        raise RuntimeError(f"Missing target Go symbols: {missing}")
    return found
