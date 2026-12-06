import math
import string

from app.flagfinder.flag_finder import contains_flag

# Standard English letter frequencies (sum ~ 1.0)
_ENGLISH_FREQ = {
    "a": 0.08167, "b": 0.01492, "c": 0.02782, "d": 0.04253,
    "e": 0.12702, "f": 0.02228, "g": 0.02015, "h": 0.06094,
    "i": 0.06966, "j": 0.00153, "k": 0.00772, "l": 0.04025,
    "m": 0.02406, "n": 0.06749, "o": 0.07507, "p": 0.01929,
    "q": 0.00095, "r": 0.05987, "s": 0.06327, "t": 0.09056,
    "u": 0.02758, "v": 0.00978, "w": 0.02360, "x": 0.00150,
    "y": 0.01974, "z": 0.00074,
}

_COMMON_BIGRAMS = frozenset({
    "th", "he", "in", "er", "an", "re", "on", "at", "en", "nd",
    "ti", "es", "or", "te", "of", "ed", "is", "it", "al", "ar",
    "st", "to", "nt", "ng", "se", "ha", "as", "ou", "io", "le",
    "ve", "co", "me", "de", "hi", "ri", "ro", "ic", "ne", "ea",
})

_COMMON_WORDS = (
    "the", "and", "that", "have", "for", "not", "with", "you",
    "this", "but", "his", "from", "they", "say", "her", "she",
    "will", "one", "all", "would", "there", "their", "what",
    "hello", "world", "flag", "secret", "key", "crypto", "pass",
)


def _bigram_score(text: str) -> float:
    """Return a [0, 1] ratio of common English bigrams among alphabetic pairs."""
    lower = text.lower()
    pairs = 0
    hits = 0
    for i in range(len(lower) - 1):
        a, b = lower[i], lower[i + 1]
        if "a" <= a <= "z" and "a" <= b <= "z":
            pairs += 1
            if a + b in _COMMON_BIGRAMS:
                hits += 1
    if pairs == 0:
        return 0.0
    return min((hits / pairs) * 2.0, 1.0)


def _english_frequency_score(text: str) -> float:
    """Return a [0, 1] similarity score against English letter frequencies."""
    letters = [ch.lower() for ch in text if "a" <= ch.lower() <= "z"]
    if not letters:
        return 0.0

    total = len(letters)
    counts: dict[str, int] = {}
    for ch in letters:
        counts[ch] = counts.get(ch, 0) + 1

    # Bhattacharyya coefficient works cleanly for both short and long strings.
    bc = sum(
        math.sqrt((count / total) * _ENGLISH_FREQ.get(ch, 0.0))
        for ch, count in counts.items()
    )
    return min(bc, 1.0)


def score_output(
    value: str,
    flag_format: str | None = None,
) -> float:
    """
    Score how likely a decoded value is to be meaningful text.

    Higher score = more likely to be useful CTF output.
    """
    if not value:
        return 0.0

    score = 0.0
    length = len(value)

    printable = sum(char in string.printable for char in value)
    printable_ratio = printable / length
    score += printable_ratio * 45.0

    alpha_or_space = sum(char.isalpha() or char == " " for char in value)
    score += (alpha_or_space / length) * 15.0

    # Penalize control characters (excluding common whitespace) and replacement chars.
    controls = sum(
        (not char.isprintable() and char not in "\n\t\r") or char == "\ufffd"
        for char in value
    )
    score -= controls * 15.0

    # Reward English-like letter distribution and common English bigrams.
    score += _english_frequency_score(value) * 20.0
    score += _bigram_score(value) * 10.0

    # Penalize noisy punctuation uncommon in plaintext/flags (e.g. XOR gibberish).
    noisy_chars = sum(1 for ch in value if ch in "<>\\^|`~")
    score -= noisy_chars * 8.0

    # Small bonus for recognizable English / CTF vocabulary.
    lowered = value.lower()
    word_hits = sum(1 for word in _COMMON_WORDS if word in lowered)
    score += min(word_hits * 2.5, 10.0)

    # Strong signal for common or user-specified CTF flag formats.
    if contains_flag(value, flag_format=flag_format):
        score += 35.0
    elif any(marker in lowered for marker in ("ctf{", "flag{", "htb{", "thm{")):
        score += 20.0

    return round(max(score, 0.0), 2)
