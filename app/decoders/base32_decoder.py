"""
Base32 decoder for CryptoHunter.
"""

import base64
import binascii


def is_base32(value: str) -> bool:
    """
    Check whether a string is a valid Base32 value.

    Returns:
        True if the input can be decoded as Base32,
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


def decode_base32(value: str) -> str:
    """
    Decode a Base32 string into UTF-8 text.

    Raises:
        ValueError: If the input is not valid Base32
                    or does not decode to UTF-8 text.
    """
    value = value.strip()

    if not is_base32(value):
        raise ValueError("Input is not valid Base32.")

    try:
        decoded = base64.b32decode(value, casefold=True)
        return decoded.decode("utf-8")
    except (binascii.Error, UnicodeDecodeError) as exc:
        raise ValueError(
            "Base32 input could not be decoded as UTF-8 text."
        ) from exc
