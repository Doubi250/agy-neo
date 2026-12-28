#!/bin/sh
# PreToolUse guard for read_file|view_file: blocks oversized/uncompressed audio
# so raw multi-MB WAV/FLAC/CAF files are never base64-encoded into conversation history.
set -eu

PATH="/opt/homebrew/bin:/usr/local/bin:$PATH"
PAYLOAD=$(cat)

# Fast path: skip Python entirely when no audio extension appears in the payload.
# Uses POSIX character classes so mixed-case extensions (e.g. Clip.Wav) never bypass.
case "$PAYLOAD" in
  *.[wW][aA][vV]*|*.[fF][lL][aA][cC]*|*.[aA][iI][fF][fF]*|*.[aA][iI][fF]*|*.[cC][aA][fF]*|*.[pP][cC][mM]*|*.[mM][pP]3*|*.[mM]4[aA]*|*.[mM]4[bB]*|*.[aA][aA][cC]*|*.[oO][gG][gG]*|*.[oO][gG][aA]*|*.[oO][pP][uU][sS]*|*.[wW][eE][bB][mM]*)
    ;;
  *)
    printf '{"decision":"allow"}\n'
    exit 0
    ;;
esac

# Pass payload via stdin (not envp) to avoid macOS ARG_MAX (E2BIG) on large turns.
printf '%s' "$PAYLOAD" | exec python3 -c '
import hashlib, json, os, pathlib, shlex, sys, urllib.parse

UNCOMPRESSED_EXTS = {".wav", ".flac", ".aiff", ".aif", ".caf", ".pcm"}
COMPRESSED_EXTS = {".mp3", ".m4a", ".m4b", ".aac", ".ogg", ".oga", ".opus", ".webm"}
UNCOMPRESSED_LIMIT = 2 * 1024 * 1024   # 2 MB
COMPRESSED_LIMIT = 10 * 1024 * 1024    # 10 MB
ALLOW = "{\"decision\":\"allow\"}"

try:
    data = json.load(sys.stdin)
except Exception:
    print(ALLOW)
    sys.exit(0)

args = (data.get("toolCall") or {}).get("args") or {}
raw_path = args.get("Path") or args.get("AbsolutePath") or args.get("path") or ""
if not isinstance(raw_path, str) or not raw_path.strip():
    print(ALLOW)
    sys.exit(0)

cleaned = raw_path.strip()
if cleaned.startswith("file://"):
    cleaned = urllib.parse.unquote(urllib.parse.urlparse(cleaned).path)

p = pathlib.Path(os.path.expanduser(cleaned))
if not p.is_absolute():
    cwd = data.get("cwd") or ""
    if cwd:
        p = pathlib.Path(cwd) / p

ext = p.suffix.lower()
if ext not in UNCOMPRESSED_EXTS and ext not in COMPRESSED_EXTS:
    print(ALLOW)
    sys.exit(0)

try:
    size = p.stat().st_size
except OSError:
    # Let read_file report missing/unreadable files normally.
    print(ALLOW)
    sys.exit(0)

limit = UNCOMPRESSED_LIMIT if ext in UNCOMPRESSED_EXTS else COMPRESSED_LIMIT
if size <= limit:
    print(ALLOW)
    sys.exit(0)

size_mb = size / (1024 * 1024)
limit_str = f"{limit // (1024 * 1024)} MB" if limit >= 1024 * 1024 else f"{limit // 1024} KB"
safe_stem = "".join(c if c.isalnum() or c in "._-" else "_" for c in p.stem) or "clip"
tag = hashlib.sha256(str(p).encode("utf-8", "replace")).hexdigest()[:6]
tmp_out = f"/tmp/agy-audio/{safe_stem}-{tag}.mp3"
q_src = shlex.quote(str(p))
q_out = shlex.quote(tmp_out)

reason = (
    f"Blocked direct read_file on oversized audio ({p.name}: {size_mb:.2f} MB, "
    f"limit {limit_str} for {ext}). Antigravity base64-encodes audio (+33%) and "
    f"re-uploads it on every subsequent turn. Convert into a temporary folder "
    f"(/tmp/agy-audio/) first without modifying the original:\n"
    f"  Speech/TTS review (24kHz mono 48kbps, ~25x smaller):\n"
    f"    mkdir -p /tmp/agy-audio && ffmpeg -y -i {q_src} -ac 1 -ar 24000 -c:a libmp3lame -b:a 48k {q_out}\n"
    f"  Acoustic/stereo check (slice target segment or use 48kHz stereo 128kbps):\n"
    f"    mkdir -p /tmp/agy-audio && ffmpeg -y -ss 0 -t 30 -i {q_src} -ac 2 -ar 48000 -c:a libmp3lame -b:a 128k {q_out}\n"
    f"Then read {tmp_out} (prefer a fresh one-shot research subagent with Model=\"inherit\" "
    f"when inspecting multiple clips so audio does not accumulate in the main conversation)."
)
print(json.dumps({"decision": "deny", "reason": reason}))
'
