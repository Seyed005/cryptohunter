"""Hex/Unicode escape detection logic for CryptoHunter."""

import re

_ESC_RE = re.compile(r"(?:\\x[0-9A-Fa-f]{2}|\\u[0-9A-Fa-f]{4})")


def detect_escape(value: str) -> bool:
    """Return True if value contains \\xXX or \\uXXXX escape sequences."""
    if not value:
        return False
    return bool(_ESC_RE.search(value))
