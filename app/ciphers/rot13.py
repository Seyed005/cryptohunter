"""
ROT13 cipher implementation for CryptoHunter.
"""

import codecs


def rot13(value: str) -> str:
    """
    Apply ROT13 transformation to a string.

    ROT13 is symmetric, so applying it twice
    returns the original input.

    Args:
        value: Input text.

    Returns:
        ROT13-transformed text.

    Raises:
        ValueError: If the input is empty.
    """
    if not value:
        raise ValueError("Input cannot be empty.")

    return codecs.decode(value, "rot_13")
