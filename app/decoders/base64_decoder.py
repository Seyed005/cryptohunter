"""
Base64 decoder for CryptoHunter.
"""

import base64
import binascii
import re

_URLSAFE_B64_RE = re.compile(r"^[A-Za-z0-9_-]+=*$")


def _decode_raw_base64(value: str) -> bytes:
    stripped = value.strip()
    if not stripped:
        raise ValueError("Empty Base64 input.")

    # Support URL-safe Base64 ('-' or '_') with optional missing '=' padding.
    if "-" in stripped or "_" in stripped:
        if not _URLSAFE_B64_RE.fullmatch(stripped) or len(stripped) % 4 == 1:
            raise ValueError("Invalid URL-safe Base64.")
        padded = stripped + ("=" * ((4 - len(stripped) % 4) % 4))
        return base64.urlsafe_b64decode(padded)

    return base64.b64decode(stripped, validate=True)


def is_base64(value: str) -> bool:
    """
    Check whether a string is valid Base64 (standard or URL-safe).

    Returns:
        True if the input can be decoded as Base64,
        otherwise False.
    """
    value = value.strip()

    if not value:
        return False

    try:
        _decode_raw_base64(value)
        return True
    except (binascii.Error, ValueError):
        return False


def decode_base64(value: str) -> str:
    """
    Decode a Base64 (standard or URL-safe) string into UTF-8 text.

    Raises:
        ValueError: If the input is invalid Base64 or
                    does not contain valid UTF-8 text.
    """
    value = value.strip()

    if not is_base64(value):
        raise ValueError("Input is not valid Base64.")

    try:
        decoded = _decode_raw_base64(value)
        return decoded.decode("utf-8")
    except (binascii.Error, UnicodeDecodeError, ValueError) as exc:
        raise ValueError(
            "Base64 input could not be decoded as UTF-8 text."
        ) from exc
