"""Go `pclntab` symbol resolution with per-group isolation for Windows PE32+ binaries."""

from __future__ import annotations

import hashlib
import struct
from collections.abc import Iterable

from agy_patch.symbols import (
    OPTIONAL_SYMBOLS as UPSTREAM_OPTIONAL_SYMBOLS,
    TARGET_SYMBOLS as UPSTREAM_TARGET_SYMBOLS,
)

from .paths import load_meta_cache, save_meta_cache
from .pe import PEInfo

WIN_EXTRA_SYMBOLS: dict[str, str] = {
    "AllowCustomModels": "google3/third_party/jetski/cli/store/store.(*Manager).AllowCustomModels",
    "BannerWithInfo": "google3/third_party/jetski/cli/render/render.BannerWithInfo",
    "CustomModelsEnabled": "google3/third_party/jetski/cli/backend/backend.(*ServerBackend).CustomModelsEnabled",
    "ResolveModel": "google3/third_party/jetski/cli/backend/backend.ResolveModel",
    "appendCustomModels": "google3/third_party/jetski/cli/backend/backend.(*ServerBackend).appendCustomModels",
    "collapseWhitespace": "google3/third_party/jetski/cli/render/render.collapseWhitespace",
    "glamourStyle": "google3/third_party/jetski/cli/render/render.glamourStyle",
    "hubCustomModelsWatch": "google3/third_party/jetski/language_server/language_server.(*hubCustomModels).watch",
    "promptPinsLookupOrPin": "google3/third_party/jetski/cortex/customizations/customizations.(*PromptPins).lookupOrPin",
    "stringsReplace": "strings.Replace",
}

TARGET_SYMBOLS: dict[str, str] = {**UPSTREAM_TARGET_SYMBOLS, **WIN_EXTRA_SYMBOLS}
OPTIONAL_SYMBOLS: dict[str, str] = {
    **UPSTREAM_OPTIONAL_SYMBOLS,
    "acpServerTurnsPtrCustomModelsEnabled": "google3/third_party/jetski/cli/acp/server/server.(*serverTurns).CustomModelsEnabled",
    "acpServerTurnsValCustomModelsEnabled": "google3/third_party/jetski/cli/acp/server/server.serverTurns.CustomModelsEnabled",
    "selectgo": "runtime.selectgo",
    "timeNewTicker": "time.NewTicker",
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
