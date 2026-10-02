"""
Base64 detection logic for CryptoHunter.
"""

import base64
import binascii


def detect_base64(value: str) -> bool:
    """
    Determine whether the supplied value is valid Base64.

    Args:
        value: Input string to analyze.

    Returns:
        True if the value is valid Base64,
        otherwise False.
    """
    value = value.strip()

    if not value:
        return False

    try:
        base64.b64decode(value, validate=True)
        return True
    except (binascii.Error, ValueError):
        return False

