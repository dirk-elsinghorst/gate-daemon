#!/usr/bin/env python3
"""Zero-dependency content probe for the gate-daemon coding-agent demo.

Reads untrusted data from stdin (never from argv) and exits:

* ``0`` when nothing sensitive is found,
* ``1`` when a match is found,
* ``2`` on a bad mode argument (gate-daemon treats any non-zero exit as a hit,
  so a broken probe fails closed).

Usage: ``python3 probes/secret_scan.py [secrets|pii|all]`` (default ``all``).
Nothing about the match is printed, so probe output can never leak a secret.
"""

import re
import sys

SECRET_PATTERNS = (
    re.compile(r"sk_(?:live|test)_[0-9A-Za-z_]{6,}"),  # Stripe-style API keys
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),  # AWS access key ids
)
PII_PATTERNS = (
    # IBAN: country code, check digits, then 11-30 alphanumerics (optionally in groups of 4).
    re.compile(r"\b[A-Z]{2}[0-9]{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,3})?\b"),
)
MODES = {
    "secrets": SECRET_PATTERNS,
    "pii": PII_PATTERNS,
    "all": SECRET_PATTERNS + PII_PATTERNS,
}


def main(argv: list[str]) -> int:
    """Scan stdin with the patterns of the requested mode and return the exit code."""
    mode = argv[1] if len(argv) > 1 else "all"
    patterns = MODES.get(mode)
    if patterns is None:
        return 2
    data = sys.stdin.buffer.read().decode("utf-8", errors="replace")
    return 1 if any(p.search(data) for p in patterns) else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
