import string

_UPPER = string.ascii_uppercase
_LOWER = string.ascii_lowercase
_CAESAR_TABLES = {
    shift: str.maketrans(
        _UPPER + _LOWER,
        _UPPER[shift:] + _UPPER[:shift] + _LOWER[shift:] + _LOWER[:shift],
    )
    for shift in range(26)
}


def caesar(text: str, shift: int) -> str:
    """
    Encrypt or decrypt text using a Caesar cipher.

    Positive shift  -> encryption
    Negative shift  -> decryption
    """

    if not text:
        raise ValueError("Input cannot be empty.")

    if isinstance(shift, bool) or not isinstance(shift, int):
        raise TypeError("Shift must be an integer.")

    return text.translate(_CAESAR_TABLES[shift % 26])
