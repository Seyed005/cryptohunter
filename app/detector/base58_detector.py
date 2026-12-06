"""Base58 detection logic for CryptoHunter."""

from app.decoders.base58_decoder import decode_base58, is_base58
from app.decoders.hex_decoder import is_hex


def detect_base58(value: str) -> bool:
    """Return True when value is plausible Base58-encoded text."""
    stripped = value.strip()
    if len(stripped) < 6 or not is_base58(stripped):
        return False

    # Avoid misclassifying pure hex strings or plain lowercase/single-case words.
    if is_hex(stripped):
        return False
    if stripped.isalpha() and (stripped.islower() or stripped.isupper()):
        return False

    try:
        text = decode_base58(stripped)
    except ValueError:
        return False

    if not text:
        return False

    return all((0x20 <= ord(ch) <= 0x7E) or ch in "\n\r\t" for ch in text)
