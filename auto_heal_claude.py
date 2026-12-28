#!/usr/bin/env python3
"""Legacy automatic adaptation entry point, retired from the production path."""
import sys


def main(argv=None):
    # Preserve an unambiguous nonzero response for all old callers. This
    # entry point does not parse or interpret their requested operations.
    print(
        "Automatic adaptation is unavailable. "
        "Use sync_upstream.py --skip-binary for read-only upstream review.",
        file=sys.stderr,
    )
    return 2


if __name__ == "__main__":
    raise SystemExit(main())

