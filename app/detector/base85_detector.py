"""Base85 / Ascii85 detection logic for CryptoHunter."""

from app.decoders.base85_decoder import decode_base85, is_base85
from app.decoders.hex_decoder import is_hex
from app.detector.base64_detector import detect_base64


def detect_base85(value: str) -> bool:
    """Return True when value is plausible Base85 or Ascii85-encoded text."""
    stripped = value.strip()
    if len(stripped) < 5 or not is_base85(stripped):
        return False

    is_adobe = stripped.startswith("<~") and stripped.endswith("~>")
    if not is_adobe:
        if is_hex(stripped) or detect_base64(stripped):
            return False
        if stripped.isalpha():
            return False

    try:
        text = decode_base85(stripped)
    except ValueError:
        return False

    if not text:
        return False

    return all((0x20 <= ord(ch) <= 0x7E) or ch in "\n\r\t" for ch in text)
