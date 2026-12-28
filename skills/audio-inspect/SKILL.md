---
name: audio-inspect
description: >-
  Transcode and isolate audio inspection so raw audio never bloats conversation
  history. Use whenever listening to, transcribing, or comparing audio files
  (`.wav`, `.flac`, `.aiff`, `.caf`, `.mp3`, `.m4a`, `.ogg`, `.opus`, voice or
  TTS clips).
---

# Audio Inspection & Transcoding Isolation

Antigravity base64-encodes every audio file (`+33%`) and re-uploads it on every
subsequent turn. Never feed raw multi-MB uncompressed audio (`.wav`, `.flac`,
`.aiff`, `.caf`, `.pcm`) directly into `read_file`—the `PreToolUse`
`audio-read-guard` hook blocks uncompressed audio over `2 MB` and compressed
audio over `10 MB`.

## 1. Pre-Check & Explicit Transcode (into `/tmp/agy-audio/`)

Before listening, inspect duration and channels if uncertain (`ffprobe`), then
transcode explicitly into a unique temporary path under `/tmp/agy-audio/`
without modifying original files so both you and any subagent know the exact
proxy format being evaluated:

- **Speech, voice, or TTS review (default — `24kHz mono 48kbps MP3`, ~25x smaller):**
  ```sh
  mkdir -p /tmp/agy-audio && ffmpeg -y -i "<src>" -ac 1 -ar 24000 -c:a libmp3lame -b:a 48k "/tmp/agy-audio/<unique-name>.mp3"
  ```
- **Acoustic, stereo, or mix quality audit (preserve stereo & higher fidelity, or slice only the target window):**
  ```sh
  mkdir -p /tmp/agy-audio && ffmpeg -y -ss <start> -t <secs> -i "<src>" -ac 2 -ar 48000 -c:a libmp3lame -b:a 128k "/tmp/agy-audio/<unique-name>.mp3"
  ```

Keep each transcoded clip `<= 10 MB` (split very long recordings into segments
with `-ss` / `-t`). *(Note: in strict non-YOLO permission modes where `/tmp`
prompts for read approval, stage proxies under `<Artifact Directory Path>/audio-proxy/`
instead, which is auto-readable by both main and subagent sessions.)*

## 2. Fresh-Context Subagent Dispatch (`Model: "inherit"`)

- **Always use `Model: "inherit"`:** Audio evaluation (prosody, tone, pacing,
  pronunciation, artifacts) is nuanced—do **not** downgrade to Hydrogen/flash.
- **Built-in `research` subagent (`1x` quota):** Transcode in the main thread
  into `/tmp/agy-audio/` first (pure shell text; zero audio enters main context),
  then launch `invoke_subagent(TypeName="research", Model="inherit")` to
  `read_file` the transcoded MP3s. Never create a disk `agent.md` (`4x` quota).
- **Self-contained handoff brief:** Because the subagent starts in a fresh
  context window, pass a complete brief: task goal, evaluation rubric (what to
  listen for), exact proxy MP3 paths, original filenames, and transcoding
  parameters (`24kHz mono 48k` vs `48kHz stereo 128k`) so it never mistakes
  proxy compression for source defects.
- **Batching:** Keep tightly related comparison clips together (roughly up to
  ~6–10 clips or ~10 MB combined MP3 per subagent); shard larger sets across
  parallel fresh subagents.
- **One-shot only—never reuse:** Once an audio subagent returns its report, do
  **not** `send_message` to feed it more clips; launch a fresh subagent for the
  next batch or round.
- **Single short clip exception:** One short transcoded clip (`<= 300 KB`) may
  be read directly in the main conversation if the session is short; otherwise
  delegate.

## 3. Return Contract & Cleanup

Require a compact structured text report per clip:
- Original filename + proxy path, timestamped observations (`mm:ss`),
  transcript/prosody/quality verdict, and concrete actionable notes.

Act on the text report—**do not `read_file` the subagent's audio clips back into
the main conversation.** Remove temporary files in `/tmp/agy-audio/` once the
task finishes.
