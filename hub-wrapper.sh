#!/bin/zsh
# Antigravity wrapper (~/.local/bin/agy -> ~/.local/bin/agy-bin): unified local CLIProxyAPI
# gateway routing, agy-neo.conf policy, and macOS Keychain SSH fix for all CLI and daemon callers.

# Defense-in-depth alongside the in-binary auto-update patch; explicit `agy update` bypasses this
# and updates ~/.local/bin/agy-bin in place via os.Executable().
export AGY_CLI_DISABLE_AUTO_UPDATE=true

agy_bin=$HOME/.local/bin/agy-bin

# Load policy from agy-neo.conf: native keepalive (AGY_CACHE_MAX_TOUCHES) and
# auto-compaction threshold (AGY_CLI_AUTO_COMPACT_OVERRIDE).
() {
  local neo_conf=${AGY_NEO_CONFIG:-$HOME/.gemini/antigravity-cli/agy-neo.conf}
  local CACHE_KEEPALIVE=on CACHE_TTL=5m CACHE_MAX_TOUCHES=4 AUTO_COMPACT_WINDOW=512K
  [[ -r $neo_conf ]] && source $neo_conf 2>/dev/null
  local gate=${AGY_CACHE_KEEPALIVE:-$CACHE_KEEPALIVE}
  if [[ "${gate:l}" == (0|false|off|no) ]]; then
    export AGY_CACHE_MAX_TOUCHES=0
  else
    export AGY_CACHE_MAX_TOUCHES="${AGY_CACHE_MAX_TOUCHES:-$CACHE_MAX_TOUCHES}"
  fi
  # An empty value activates the binary's 512K fallback. A nonnumeric spec
  # makes the native parser defer to the model's own compaction limit.
  local win=${AGY_CLI_AUTO_COMPACT_OVERRIDE-${AUTO_COMPACT_WINDOW:-}}
  [[ -z "${win//[[:space:]]/}" || "${win:l}" == (0|false|off|no|default) ]] && win=off
  export AGY_CLI_AUTO_COMPACT_OVERRIDE="$win"
}

# Preserve macOS Keychain OAuth when SSH_* variables leak into a Keychain-capable session
# (e.g., a local Aqua tmux server attached over SSH, where update-environment injects
# SSH_CONNECTION into new panes, or an SSH session with an explicitly unlocked login keychain).
# SSH_AUTH_SOCK is intentionally left intact so forwarded SSH agents keep working.
if [[ -n "${SSH_TTY:-}${SSH_CLIENT:-}${SSH_CONNECTION:-}" ]]; then
  if [[ "$(/bin/launchctl managername 2>/dev/null)" == "Aqua" ]] ||
     /usr/bin/security show-keychain-info "$HOME/Library/Keychains/login.keychain-db" >/dev/null 2>&1; then
    unset SSH_TTY SSH_CLIENT SSH_CONNECTION
  fi
fi

# Local gateway settings (CLIProxyAPI). Built-in catalog IDs keep "(Low|Medium|High|XHigh)"
# labels for effort gauges and send base model + thinkingConfig.thinkingLevel on the wire.
# Routing via AGY_LLM_GATEWAY_* keeps sessions on modelapiccpa -> buildGatewayHTTPRequest,
# unifying local gateway sessions with Google's native 4m30s prompt-cache keepalive engine.
use_local_gateway() {
  local gateway_env=$HOME/.gemini/agy-gateway.env
  if [[ -f $gateway_env ]]; then
    source $gateway_env 2>/dev/null
  fi
  export GEMINI_API_KEY="${GEMINI_API_KEY:-${CPA_API_KEY:-}}"
  export GOOGLE_GEMINI_BASE_URL="${GOOGLE_GEMINI_BASE_URL:-http://127.0.0.1:5233}"
  export AGY_LLM_GATEWAY_URL="${AGY_LLM_GATEWAY_URL:-$GOOGLE_GEMINI_BASE_URL}"
  export AGY_LLM_GATEWAY_API_KEY="${AGY_LLM_GATEWAY_API_KEY:-$GEMINI_API_KEY}"
  export AGY_LLM_GATEWAY_WIRE_PROTOCOL="${AGY_LLM_GATEWAY_WIRE_PROTOCOL:-genai}"
  # Respect rich models.list in ~/.gemini/config/config.json (which carries displayName,
  # maxTokens, maxOutputTokens, supportsThinking, and supportsThoughtCirculation for custom
  # gateway models) unless AGY_LLM_GATEWAY_MODELS is explicitly set.
  if [[ -n "${AGY_LLM_GATEWAY_MODELS:-}" ]]; then
    export AGY_LLM_GATEWAY_MODELS
  else
    local jq_bin=""
    jq_bin="$(PATH="/usr/bin:/opt/homebrew/bin:/usr/local/bin:${PATH:-}" command -v jq 2>/dev/null || true)"
    if [[ -z "$jq_bin" ]] || ! "$jq_bin" -e '(.models.list | type == "array") and ([.models.list[] | select((.modelId // "") != "")] | length > 0)' "$HOME/.gemini/config/config.json" >/dev/null 2>&1; then
      export AGY_LLM_GATEWAY_MODELS="gemini-4-neon-low,gemini-4-neon-medium,gemini-4-neon-high,gemini-4-neon-xhigh,gemini-4-carbon-low,gemini-4-carbon-medium,gemini-4-carbon-high,gemini-4-hydrogen-low,gemini-4-hydrogen-medium,gemini-4-hydrogen-high,gemini-4-hydrogen-xhigh"
    fi
  fi
  # Background tiers: titles and command safety checks (flash_lite), subagents (flash, pro).
  export AGY_LLM_GATEWAY_TIER_FLASH_LITE="${AGY_LLM_GATEWAY_TIER_FLASH_LITE:-gemini-4-hydrogen-high}"
  export AGY_LLM_GATEWAY_TIER_FLASH="${AGY_LLM_GATEWAY_TIER_FLASH:-gemini-4-neon-xhigh}"
  export AGY_LLM_GATEWAY_TIER_PRO="${AGY_LLM_GATEWAY_TIER_PRO:-gemini-4-carbon-high}"
}

# Only inline --settings selects the Gemini gateway on the CLI. Prompt text and file paths
# are opaque, including examples containing --hub or a modelProvider key. Public `agy --hub`
# (v1.6.0+) uses Google sign-in by default like plain `agy`, routing to the local gateway only
# when AGY_LOCAL_GATEWAY=on, ANTIGRAVITY_VSCODE_HOST=1, or --settings selects gemini.
typeset -a args=("$@")
integer gateway=0 gateway_off=0 explicit_model=0 hub=0 i
inline_model=""
[[ "${AGY_LOCAL_GATEWAY:l}" == (0|false|off|no) ]] && gateway_off=1
if (( !gateway_off )) && [[ "${AGY_LOCAL_GATEWAY:l}" == (1|true|on|yes) || ( "${1:-}" == acp && "${AGY_ACP_GATEWAY:-0}" == 1 ) ]]; then
  gateway=1
fi
for (( i=1; i <= ${#args}; ++i )); do
  case "${args[i]}" in
    --) break ;;
    --hub|--hub=true)
      hub=1
      (( !gateway_off )) && [[ "${ANTIGRAVITY_VSCODE_HOST:l}" == (1|true|yes) ]] && gateway=1
      continue
      ;;
    --hub-port) (( ++i )); continue ;;
    --model) explicit_model=1; (( ++i )); continue ;;
    --model=*) explicit_model=1; continue ;;
    -p|--print|--prompt|-i|--prompt-interactive) (( ++i )); continue ;;
    --settings) (( ++i <= ${#args} )) || break; prefix="" ;;
    --settings=*) prefix="--settings=" ;;
    *) continue ;;
  esac
  (( gateway_off )) && continue
  settings=${args[i]#"$prefix"}
  [[ "$settings" == *'"modelProvider"'* || "$settings" == *'"model"'* ]] || continue
  # Clear only the top-level selector so agy uses modelapiccpa with session affinity.
  if rewritten=$(print -rn -- "$settings" | PATH="/usr/bin:/opt/homebrew/bin:/usr/local/bin:$PATH" jq -ce '
    select(type == "object" and .modelProvider == "gemini") | .modelProvider = ""
  ' 2>/dev/null); then
    args[i]="$prefix$rewritten"
    gateway=1
  fi
  if [[ "$settings" == *'"model"'* ]]; then
    inline_model=$(print -rn -- "$settings" | PATH="/usr/bin:/opt/homebrew/bin:/usr/local/bin:$PATH" jq -r '
      .model | select(type == "string" and length > 0)
    ' 2>/dev/null)
  fi
done
if (( gateway )); then
  use_local_gateway
  # Settings expect display names. --model accepts both names and IDs, avoiding
  # the silent fallback to the first catalog entry for a raw ID in settings.
  if (( !explicit_model && !hub )) && [[ -n "$inline_model" && "${1:-}" != acp ]]; then
    args=("--model=$inline_model" "${args[@]}")
  fi
fi
exec "$agy_bin" "${args[@]}"
