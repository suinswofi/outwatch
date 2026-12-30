#!/usr/bin/env python3
"""Installed launcher for outwatch (used by .deb/.rpm packages)."""
import os
import sys

SCRIPT_DIR = os.path.dirname(os.path.realpath(__file__))
candidates = []
env_lib = os.environ.get("OUTWATCH_LIB_DIR")
if env_lib:
    candidates.append(env_lib)
candidates.append(os.path.join(os.path.dirname(SCRIPT_DIR), "lib", "outwatch"))
candidates.append("/usr/lib/outwatch")

for candidate in candidates:
    if candidate and os.path.isdir(os.path.join(candidate, "outwatch")):
        sys.path.insert(0, candidate)
        break

if os.path.basename(sys.argv[0]).startswith("outwatchd"):
    from outwatch.cli import outwatchd_main as entry  # noqa: E402
else:
    from outwatch.cli import main as entry  # noqa: E402

if __name__ == "__main__":
    sys.exit(entry())
