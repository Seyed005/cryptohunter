"""
Base64 detection logic for CryptoHunter.
"""

from app.decoders.base64_decoder import decode_base64, is_base64


def detect_base64(value: str) -> bool:
    """
    Determine whether the supplied value is valid Base64 (standard or URL-safe).

    Args:
        value: Input string to analyze.

    Returns:
        True if the value is valid Base64 that decodes to valid text,
        otherwise False.
    """
    value = value.strip()

    if not value or not is_base64(value):
        return False

    try:
        text = decode_base64(value)
    except ValueError:
        return False

    if not text:
        return False

    return not any(ord(ch) < 32 and ch not in "\n\r\t" for ch in text)

