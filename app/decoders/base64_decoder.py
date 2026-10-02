"""
Base64 decoder for CryptoHunter.
"""

import base64
import binascii


def is_base64(value: str) -> bool:
    """
    Check whether a string is valid Base64.

    Returns:
        True if the input can be decoded as Base64,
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


def decode_base64(value: str) -> str:
    """
    Decode a Base64 string into UTF-8 text.

    Raises:
        ValueError: If the input is invalid Base64 or
                    does not contain valid UTF-8 text.
    """
    value = value.strip()

    if not is_base64(value):
        raise ValueError("Input is not valid Base64.")

    try:
        decoded = base64.b64decode(value, validate=True)
        return decoded.decode("utf-8")
    except (binascii.Error, UnicodeDecodeError) as exc:
        raise ValueError(
            "Base64 input could not be decoded as UTF-8 text."
        ) from exc
