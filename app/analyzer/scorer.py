import string


def score_output(value: str) -> float:
    """
    Score how likely a decoded value is to be meaningful text.

    Higher score = more likely to be useful CTF output.
    """

    if not value:
        return 0.0

    score = 0.0

    printable = sum(char in string.printable for char in value)
    printable_ratio = printable / len(value)

    # Reward printable output.
    score += printable_ratio * 60

    # Reward alphabetic characters.
    alphabetic = sum(char.isalpha() for char in value)
    alphabetic_ratio = alphabetic / len(value)

    score += alphabetic_ratio * 20

    # Penalize control characters.
    controls = sum(
        not char.isprintable() and char not in "\n\t\r"
        for char in value
    )

    score -= controls * 10

    # Strong signal for common CTF flag formats.
    lowered = value.lower()

    if "ctf{" in lowered:
        score += 20

    if "flag{" in lowered:
        score += 20

    return round(max(score, 0.0), 2)
