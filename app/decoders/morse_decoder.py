MORSE_CODE = {
    "A": ".-",
    "B": "-...",
    "C": "-.-.",
    "D": "-..",
    "E": ".",
    "F": "..-.",
    "G": "--.",
    "H": "....",
    "I": "..",
    "J": ".---",
    "K": "-.-",
    "L": ".-..",
    "M": "--",
    "N": "-.",
    "O": "---",
    "P": ".--.",
    "Q": "--.-",
    "R": ".-.",
    "S": "...",
    "T": "-",
    "U": "..-",
    "V": "...-",
    "W": ".--",
    "X": "-..-",
    "Y": "-.--",
    "Z": "--..",
    "0": "-----",
    "1": ".----",
    "2": "..---",
    "3": "...--",
    "4": "....-",
    "5": ".....",
    "6": "-....",
    "7": "--...",
    "8": "---..",
    "9": "----.",
    ".": ".-.-.-",
    ",": "--..--",
    "?": "..--..",
    "!": "-.-.--",
    "/": "-..-.",
    "(": "-.--.",
    ")": "-.--.-",
    ":": "---...",
    ";": "-.-.-.",
    "=": "-...-",
    "+": ".-.-.",
    "-": "-....-",
    "_": "..--.-",
    '"': ".-..-.",
    "$": "...-..-",
    "@": ".--.-.",
    "{": "-.--..",
    "}": "-.--.-.",
}

REVERSE_MORSE = {code: char for char, code in MORSE_CODE.items()}


def split_morse_words(text: str) -> list[list[str]]:
    """Split Morse code text into words and character tokens."""
    import re

    normalized = text.strip().replace("|", " / ")
    # Support '/', ' / ', or 2+ spaces as word separators.
    raw_words = re.split(r"\s*/\s*|\s{2,}", normalized)
    return [word.split() for word in raw_words if word.strip()]


def decode_morse(text: str) -> str:
    """Decode Morse code into plain text."""

    if not isinstance(text, str):
        raise TypeError("Input must be a string.")

    if not text.strip():
        raise ValueError("Input cannot be empty.")

    words = split_morse_words(text)
    if not words:
        raise ValueError("Input cannot be empty.")

    decoded_words = []

    for characters in words:
        decoded = []

        for code in characters:
            if code not in REVERSE_MORSE:
                raise ValueError(f"Invalid Morse code: {code}")
            decoded.append(REVERSE_MORSE[code])

        decoded_words.append("".join(decoded))

    return " ".join(decoded_words)
