"""ROT47 cipher implementation for CryptoHunter."""

_ROT47_SRC = "".join(chr(c) for c in range(33, 127))
_ROT47_DST = "".join(chr(33 + ((c - 33 + 47) % 94)) for c in range(33, 127))
_ROT47_TABLE = str.maketrans(_ROT47_SRC, _ROT47_DST)


def rot47(value: str) -> str:
    """Apply symmetric ROT47 transformation over printable ASCII 33..126."""
    if not value:
        raise ValueError("Input cannot be empty.")

    return value.translate(_ROT47_TABLE)
