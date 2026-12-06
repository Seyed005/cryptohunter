from app.decoders.morse_decoder import REVERSE_MORSE, split_morse_words


def detect_morse(text: str) -> bool:
    """Return True when text appears to be valid Morse code."""

    if not isinstance(text, str):
        return False

    text = text.strip()

    if not text:
        return False

    words = split_morse_words(text)
    if not words:
        return False

    for codes in words:
        if not codes:
            return False

        for code in codes:
            if code not in REVERSE_MORSE:
                return False

    return True
