"""Base85 / Ascii85 decoder for CryptoHunter."""

import base64


def is_base85(value: str) -> bool:
    """Check whether a string is valid Ascii85 (<~...~>) or RFC1924 Base85."""
    stripped = value.strip()
    if not stripped:
        return False

    try:
        if stripped.startswith("<~") and stripped.endswith("~>"):
            base64.a85decode(stripped, adobe=True)
            return True
        base64.b85decode(stripped)
        return True
    except ValueError:
        return False


def decode_base85(value: str) -> str:
    """Decode Ascii85 or RFC1924 Base85 into UTF-8 text."""
    stripped = value.strip()
    if not is_base85(stripped):
        raise ValueError("Input is not valid Base85.")

    try:
        if stripped.startswith("<~") and stripped.endswith("~>"):
            decoded = base64.a85decode(stripped, adobe=True)
        else:
            decoded = base64.b85decode(stripped)
        return decoded.decode("utf-8")
    except (ValueError, UnicodeDecodeError) as exc:
        raise ValueError("Base85 input could not be decoded as UTF-8 text.") from exc
