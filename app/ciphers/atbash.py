import string

_ATBASH_TABLE = str.maketrans(
    string.ascii_uppercase + string.ascii_lowercase,
    string.ascii_uppercase[::-1] + string.ascii_lowercase[::-1],
)


def atbash(text: str) -> str:
    """
    Encode or decode text using the Atbash cipher.

    Atbash maps each alphabetic character to its
    corresponding character in the reversed alphabet.
    """

    if not text:
        raise ValueError("Input cannot be empty.")

    return text.translate(_ATBASH_TABLE)
