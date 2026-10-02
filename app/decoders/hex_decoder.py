"""
Hexadecimal / Base16 decoder for CryptoHunter.
"""

import binascii


def is_hex(value: str) -> bool:
    """
    Check whether a string is a valid hexadecimal value.

    Returns:
        True if the input contains only hexadecimal characters
        and has an even number of characters.
    """
    value = value.strip()

    if not value:
        return False

    if len(value) % 2 != 0:
        return False

    try:
        int(value, 16)
        return True
    except ValueError:
        return False


def decode_hex(value: str) -> str:
    """
    Decode a hexadecimal string into text.

    Raises:
        ValueError: If the input is not valid hexadecimal.
    """
    value = value.strip()

    if not is_hex(value):
        raise ValueError("Input is not valid hexadecimal.")

    try:
        decoded = binascii.unhexlify(value)
        return decoded.decode("utf-8")
    except (binascii.Error, UnicodeDecodeError) as exc:
        raise ValueError(
            "Hex input could not be decoded as UTF-8 text."
        ) from exc
