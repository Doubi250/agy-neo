"""Offline installation checks and per-group triage of a verified stock release."""

from __future__ import annotations

import hashlib
import os
from pathlib import Path
import subprocess

from . import ops, paths
from .registry import GROUP_SPECS, resolve_site_groups


def _verify_signature(path: Path) -> None:
    if not path.is_file():
        raise RuntimeError(f"Missing binary: {path}")
    result = subprocess.run(["codesign", "--verify", "--strict", str(path)], capture_output=True, text=True)
    if result.returncode:
        raise RuntimeError(f"Signature check failed for {path}: {result.stderr.strip()}")


def _installation_checks() -> list[str]:
    problems = []
    for source, target in (
        (paths.HUB_WRAPPER_SOURCE, paths.WRAPPER_TARGET),
        (paths.STATUSLINE_SOURCE, paths.STATUSLINE_TARGET),
    ):
        if not target.is_file() or target.read_bytes() != source.read_bytes() or not os.access(target, os.X_OK):
            problems.append(f"{target} missing, changed or not executable")
    conf = Path(os.environ.get("AGY_NEO_CONFIG") or paths.AGY_NEO_CONF_TARGET)
    policy = ops._read_neo_conf(conf)
    window = os.environ.get("AGY_CLI_AUTO_COMPACT_OVERRIDE", policy.get("AUTO_COMPACT_WINDOW", "512K"))
    enabled = os.environ.get("AGY_CACHE_KEEPALIVE") or policy.get("CACHE_KEEPALIVE", "on")
    touches = os.environ.get("AGY_CACHE_MAX_TOUCHES") or policy.get("CACHE_MAX_TOUCHES", "4")
    if enabled.lower() in ("0", "false", "off", "no"):
        touches = "0"
    ttl = os.environ.get("AGY_CACHE_TTL") or policy.get("CACHE_TTL", "5m")
    print(f"Policy     auto-compact={window or 'off'}  max touches={touches}  displayed TTL={ttl}")
    if not problems:
        print("Scripts    wrapper and status line match the checkout")
    return problems


def diagnose(stock: Path | None = None, verbose: bool = False) -> int:
    """Return 0 for clean static checks, 1 for failures, 2 for pending review."""
    try:
        return _diagnose(stock, verbose)
    except (OSError, RuntimeError, ValueError) as exc:
        print(f"FAIL       {exc}")
        return 1


def _diagnose(stock: Path | None, verbose: bool) -> int:
    installed = paths.AGY_BINARY_TARGET
    live = None
    old_hash = None
    problems = []
    review = []
    if stock is None:
        _verify_signature(installed)
        live = installed.read_bytes()
        stock = ops.backup_path_for(installed)
        print(f"Installed  {installed}  v{ops.detect_binary_version(installed)}")
        problems.extend(_installation_checks())
    elif installed.is_file():
        baseline = ops.backup_path_for(installed)
        if baseline.is_file():
            old_hash = ops.sha256_file(baseline)
            print(f"Baseline   {baseline}  sha256={old_hash[:16]}")
        else:
            review.append(f"Missing comparison baseline {baseline}")

    _verify_signature(stock)
    version = ops.detect_binary_version(stock)
    if version == "unknown":
        raise RuntimeError(f"Cannot read the version of {stock}")
    if live is not None and version != ops.detect_binary_version(installed):
        raise RuntimeError(f"Stock v{version} does not match the installation")
    data = stock.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    print(f"Stock      {stock}  v{version}  sha256={digest[:16]}")
    if old_hash == digest:
        review.append("Candidate matches the installed stock backup. This is a same-build check.")
    groups = resolve_site_groups(data, version, strict=True)
    sites = []
    for spec in GROUP_SPECS:
        result = groups[spec.name]
        where = f"{spec.name}  agy_patch/registry.py:{spec.resolve.__code__.co_firstlineno}"
        if isinstance(result, Exception):
            blocked = spec.needs and isinstance(groups[spec.needs], Exception)
            problems.append(f"{'Blocked' if blocked else 'Failed'} {where}  {result}")
            continue
        if not result and not spec.retirable:
            review.append(f"No sites resolved for {where}")
        sites.extend(result)
        if verbose:
            suffix = "  (retired)" if not result and spec.retirable else ""
            print(f"  {len(result):3}      {where}{suffix}")
        for site in result:
            if ops.site_state(data, site) != "unpatched":
                problems.append(f"Unexpected stock bytes in {spec.name}: {site.name}")
            if live is not None and ops.site_state(live, site) != "patched":
                problems.append(f"Installed site differs in {spec.name}: {site.name}")

    shapes = ops.stock_shapes(data, tuple(sites))
    review.extend(f"Unreviewed shape: {name}" for name in ops.unreviewed_shapes(data, tuple(sites)))
    prompt = sum(s.domain == "prompt" for s in sites)
    print(f"Resolved   {len(sites)} sites ({prompt} prompt), {len(shapes)} code shapes, "
          f"{sum(not isinstance(g, Exception) for g in groups.values())}/{len(groups)} groups")
    for item in problems:
        print(f"FAIL       {item}")
    for item in review:
        print(f"REVIEW     {item}")
    if not problems and not review:
        print("OK         Static checks passed. Runtime behavior requires separate probes.")
    return 1 if problems else 2 if review else 0
