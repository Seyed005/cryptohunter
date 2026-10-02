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
        True if the value can be decoded as Base32,
        otherwise False.
    """
    value = value.strip()

    if not value:
        return False

    try:
        base64.b32decode(value, casefold=True)
        return True
    except (binascii.Error, ValueError):
        return False
