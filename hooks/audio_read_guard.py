#!/usr/bin/env python3
"""PreToolUse guard for `read_file|view_file` preventing oversized/raw audio uploads."""

from __future__ import annotations

import hashlib
import json
import os
import pathlib
import sys
import tempfile
import urllib.parse

UNCOMPRESSED_EXTS = {".wav", ".flac", ".aiff", ".aif", ".caf", ".pcm"}
COMPRESSED_EXTS = {".mp3", ".m4a", ".m4b", ".aac", ".ogg", ".oga", ".opus", ".webm"}
UNCOMPRESSED_LIMIT = 500 * 1024       # 500 KB
COMPRESSED_LIMIT = 10 * 1024 * 1024   # 10 MB
ALLOW = '{"decision":"allow"}'


def _normalize_path(raw_path: str, cwd: str) -> pathlib.Path:
    cleaned = raw_path.strip()
    if cleaned.lower().startswith("file://"):
        parsed = urllib.parse.urlparse(cleaned)
        url_path = urllib.parse.unquote(parsed.path)
        if os.name == "nt" and len(url_path) >= 3 and url_path[0] == "/" and url_path[2] == ":":
            url_path = url_path[1:]
        cleaned = url_path
    p = pathlib.Path(os.path.expanduser(cleaned))
    if not p.is_absolute() and cwd:
        p = pathlib.Path(cwd) / p
    return p


def evaluate_payload(raw_json: str) -> str:
    """Evaluate a PreToolUse JSON payload and return decision JSON string."""
    # Fast path when no known audio extension appears anywhere in the payload.
    lower = raw_json.lower()
    if not any(ext in lower for ext in (*UNCOMPRESSED_EXTS, *COMPRESSED_EXTS)):
        return ALLOW

    try:
        data = json.loads(raw_json)
    except Exception:
        return ALLOW

    args = (data.get("toolCall") or {}).get("args") or {}
    raw_path = args.get("Path") or args.get("AbsolutePath") or args.get("path") or ""
    if not isinstance(raw_path, str) or not raw_path.strip():
        return ALLOW

    p = _normalize_path(raw_path, str(data.get("cwd") or ""))
    ext = p.suffix.lower()
    if ext not in UNCOMPRESSED_EXTS and ext not in COMPRESSED_EXTS:
        return ALLOW

    try:
        size = p.stat().st_size
    except OSError:
        return ALLOW

    limit = UNCOMPRESSED_LIMIT if ext in UNCOMPRESSED_EXTS else COMPRESSED_LIMIT
    if size <= limit:
        return ALLOW

    size_mb = size / (1024 * 1024)
    limit_str = f"{limit // (1024 * 1024)} MB" if limit >= 1024 * 1024 else f"{limit // 1024} KB"
    safe_stem = "".join(c if c.isalnum() or c in "._-" else "_" for c in p.stem) or "clip"
    tag = hashlib.sha256(str(p).encode("utf-8", "replace")).hexdigest()[:6]
    tmp_dir = pathlib.Path(tempfile.gettempdir()) / "agy-audio"
    tmp_out = tmp_dir / f"{safe_stem}-{tag}.mp3"

    src_str = str(p).replace('"', '\\"')
    out_str = str(tmp_out).replace('"', '\\"')
    dir_str = str(tmp_dir).replace('"', '\\"')

    reason = (
        f"Blocked direct read_file on oversized audio ({p.name}: {size_mb:.2f} MB, "
        f"limit {limit_str} for {ext}). Antigravity base64-encodes audio (+33%) and "
        f"re-uploads it on every subsequent turn. Transcode into temporary folder first:\n"
        f'  Speech/TTS review (24kHz mono 48kbps MP3):\n'
        f'    New-Item -ItemType Directory -Force "{dir_str}" | Out-Null; '
        f'ffmpeg -y -i "{src_str}" -ac 1 -ar 24000 -c:a libmp3lame -b:a 48k "{out_str}"\n'
        f'  Acoustic/stereo check (48kHz stereo 128kbps MP3):\n'
        f'    New-Item -ItemType Directory -Force "{dir_str}" | Out-Null; '
        f'ffmpeg -y -ss 0 -t 30 -i "{src_str}" -ac 2 -ar 48000 -c:a libmp3lame -b:a 128k "{out_str}"\n'
        f'Then read "{out_str}" (prefer a fresh one-shot research subagent with Model="inherit").'
    )
    return json.dumps({"decision": "deny", "reason": reason}, ensure_ascii=False)


def main() -> int:
    raw = sys.stdin.read()
    sys.stdout.write(evaluate_payload(raw) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
