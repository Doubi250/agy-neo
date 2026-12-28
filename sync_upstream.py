#!/usr/bin/env python3
"""Production upstream metadata review entry point.

This entry point deliberately has no installer, native diagnostics, automatic
merge, template promotion, or configuration-write path. Historical calls
requesting those operations fail closed through the strict argument parser.
"""
from upstream_review import classify_path, inspect_upstream, render_markdown_report, main

__all__ = ["classify_path", "inspect_upstream", "render_markdown_report", "main"]

if __name__ == "__main__":
    raise SystemExit(main())

