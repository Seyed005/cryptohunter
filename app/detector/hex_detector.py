"""
Hexadecimal detection logic for CryptoHunter.
"""

from app.decoders.hex_decoder import is_hex


def detect_hex(value: str) -> bool:
    """
    Determine whether the supplied value is likely hexadecimal.

    Args:
        value: Input string to analyze.

    Returns:
        True if the value is valid hexadecimal, otherwise False.
    """
    return is_hex(value)
