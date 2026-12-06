"""
Base32 detection logic for CryptoHunter.
"""

import base64
import binascii


def detect_base32(value: str) -> bool:
    """
    Determine whether the supplied value is valid Base32.

    Args:
        value: Input string to analyze.

    Returns:
        True if the value can be decoded as Base32 into valid text,
        otherwise False.
    """
    value = value.strip()

    if not value:
        return False

    core = value.rstrip("=")
    if not core:
        return False

    # Reject mixed-case or plain lowercase English words (e.g. "password")
    # unless Base32-specific digits (2-7) or '=' padding are present.
    has_lower = any("a" <= c <= "z" for c in core)
    has_upper = any("A" <= c <= "Z" for c in core)
    if has_lower and has_upper:
        return False
    if has_lower and "=" not in value and not any(c in "234567" for c in core):
        return False

    try:
        decoded = base64.b32decode(value, casefold=True)
        text = decoded.decode("utf-8")
    except (binascii.Error, ValueError, UnicodeDecodeError):
        return False

    return not any(ord(ch) < 32 and ch not in "\n\r\t" for ch in text)
