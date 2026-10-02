"""
URL decoding functionality for CryptoHunter.
"""

from urllib.parse import unquote


def decode_url(value: str) -> str:
    """
    Decode percent-encoded URL data.

    Args:
        value: URL-encoded input string.

    Returns:
        Decoded string.

    Raises:
        ValueError: If the input is empty.
    """
    if not value:
        raise ValueError("Input cannot be empty.")

    return unquote(value)
