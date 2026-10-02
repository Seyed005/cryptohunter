"""
URL encoding detection for CryptoHunter.
"""

import re


_PERCENT_ENCODED = re.compile(r"%[0-9A-Fa-f]{2}")


def detect_url(value: str) -> bool:
    """
    Determine whether a string contains valid URL percent encoding.

    Returns True when at least one valid percent-encoded sequence
    is present and there are no malformed percent sequences.
    """
    if not value:
        return False

    if not _PERCENT_ENCODED.search(value):
        return False

    # Reject malformed '%' sequences.
    percent_positions = [match.start() for match in re.finditer("%", value)]

    for position in percent_positions:
        if position + 2 >= len(value):
            return False

        sequence = value[position:position + 3]

        if not re.fullmatch(r"%[0-9A-Fa-f]{2}", sequence):
            return False

    return True

