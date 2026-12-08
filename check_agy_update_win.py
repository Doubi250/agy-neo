#!/usr/bin/env python3
"""Check for official Google Antigravity CLI Windows x64 updates and optionally download verified binaries."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import pathlib
import re
import subprocess
import sys
import urllib.request
from typing import Any

MANIFEST_URL = "https://antigravity-cli-auto-updater-974169037036.us-central1.run.app/manifests/windows_amd64.json"
VERSION_RE = re.compile(r"antigravity-cli/([\d.]+)-(\d+)/")


def fetch_manifest(url: str = MANIFEST_URL, timeout: float = 20.0) -> dict[str, Any]:
    req = urllib.request.Request(url, headers={"User-Agent": "agy-neo-win/1.0"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    dl_url = str(data.get("url") or "")
    sha512 = str(data.get("sha512") or "").lower()
    m = VERSION_RE.search(dl_url)
    version = m.group(1) if m else str(data.get("version") or "unknown")
    build = m.group(2) if m else str(data.get("build") or "")
    return {
        "manifest_url": url,
        "version": version,
        "build": build,
        "url": dl_url,
        "sha512": sha512,
        "raw": data,
    }


def detect_local_version() -> tuple[str | None, str | None]:
    candidates = [
        pathlib.Path(os.environ.get("SCOOP", "D:/ProgramData/Scoop")) / "apps" / "agy-neo" / "current" / "antigravity-cli.exe",
        pathlib.Path(os.environ.get("SCOOP", "D:/ProgramData/Scoop")) / "apps" / "antigravity-cli" / "current" / "antigravity-cli.exe",
    ]
    for cand in candidates:
        if cand.is_file():
            try:
                res = subprocess.run(
                    [str(cand), "--version"],
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=10,
                    check=False,
                )
                m = re.search(r"\b(\d+\.\d+\.\d+)\b", (res.stdout or "") + "\n" + (res.stderr or ""))
                if m:
                    return str(cand), m.group(1)
            except OSError:
                pass
    return None, None


def download_and_verify(url: str, dest: pathlib.Path, expected_sha512: str, timeout: float = 180.0) -> str:
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_name(f".{dest.name}.{os.getpid()}.dl.tmp")
    h = hashlib.sha512()
    req = urllib.request.Request(url, headers={"User-Agent": "agy-neo-win/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp, open(tmp, "wb") as out:
            while True:
                chunk = resp.read(1024 * 1024)
                if not chunk:
                    break
                h.update(chunk)
                out.write(chunk)
        actual = h.hexdigest().lower()
        if expected_sha512 and actual != expected_sha512.lower():
            raise RuntimeError(f"SHA-512 mismatch: expected {expected_sha512}, got {actual}")
        os.replace(tmp, dest)
        return actual
    except Exception:
        tmp.unlink(missing_ok=True)
        raise


def main() -> int:
    ap = argparse.ArgumentParser(description="Check official Google Antigravity CLI Windows x64 manifest.")
    ap.add_argument("--json", action="store_true", help="Print JSON output.")
    ap.add_argument("--download", type=pathlib.Path, help="Download and SHA-512 verify binary to this path.")
    args = ap.parse_args()

    info = fetch_manifest()
    local_path, local_ver = detect_local_version()
    out_obj: dict[str, Any] = {
        "latest_version": info["version"],
        "build": info["build"],
        "url": info["url"],
        "sha512": info["sha512"],
        "local_binary": local_path,
        "local_version": local_ver,
        "update_available": bool(local_ver and local_ver != info["version"]),
    }

    if args.download is not None:
        digest = download_and_verify(info["url"], args.download, info["sha512"])
        out_obj["downloaded_to"] = str(args.download)
        out_obj["verified_sha512"] = digest

    if args.json:
        print(json.dumps(out_obj, indent=2))
    else:
        print(f"Latest : v{info['version']} (build {info['build']})")
        print(f"URL    : {info['url']}")
        print(f"SHA512 : {info['sha512']}")
        if local_path:
            status = "up-to-date" if local_ver == info["version"] else "update available"
            print(f"Local  : v{local_ver or 'unknown'} ({local_path}) [{status}]")
        if args.download is not None:
            print(f"Saved  : {args.download} (SHA-512 verified)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
