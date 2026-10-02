import re

from app.decoders.morse_decoder import REVERSE_MORSE


def detect_morse(text: str) -> bool:
    """Return True when text appears to be valid Morse code."""

    if not isinstance(text, str):
        return False

    text = text.strip()

    if not text:
        return False

    words = text.split(" / ")

    for word in words:
        codes = word.split()

        if not codes:
            return False

        for code in codes:
            if code not in REVERSE_MORSE:
                return False

    return True
