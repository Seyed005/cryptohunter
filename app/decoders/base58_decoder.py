"""Base58 decoder for CryptoHunter."""

import base58

_BASE58_ALPHABET = set("123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz")


def is_base58(value: str) -> bool:
    """Check whether a string is syntactically valid Base58."""
    value = value.strip()
    if not value or not all(ch in _BASE58_ALPHABET for ch in value):
        return False

    try:
        base58.b58decode(value)
        return True
    except ValueError:
        return False


def decode_base58(value: str) -> str:
    """Decode a Base58 string into UTF-8 text."""
    value = value.strip()
    if not is_base58(value):
        raise ValueError("Input is not valid Base58.")

    try:
        decoded = base58.b58decode(value)
        return decoded.decode("utf-8")
    except (ValueError, UnicodeDecodeError) as exc:
        raise ValueError("Base58 input could not be decoded as UTF-8 text.") from exc
