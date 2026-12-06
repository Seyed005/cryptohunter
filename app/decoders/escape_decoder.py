"""Hex/Unicode escape decoder (\\xXX and \\uXXXX) for CryptoHunter."""

import re

_HEX_ESC_RE = re.compile(r"\\x([0-9A-Fa-f]{2})")
_UNI_ESC_RE = re.compile(r"\\u([0-9A-Fa-f]{4})")


def decode_escape(value: str) -> str:
    """Decode \\xXX and \\uXXXX escape sequences into UTF-8 text."""
    if not value:
        raise ValueError("Input cannot be empty.")

    def _replace_hex(match: re.Match) -> str:
        return chr(int(match.group(1), 16))

    def _replace_uni(match: re.Match) -> str:
        return chr(int(match.group(1), 16))

    out = _HEX_ESC_RE.sub(_replace_hex, value)
    out = _UNI_ESC_RE.sub(_replace_uni, out)
    return out
