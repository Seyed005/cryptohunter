import re


FLAG_PATTERNS = [
    r"\b[A-Za-z0-9_]*(?:CTF|FLAG|HTB|THM)\{[^{}\n]+\}",
]


def build_flag_patterns(flag_format: str | None = None) -> list[str]:
    """Build regex patterns for matching CTF flags."""
    if not flag_format:
        return list(FLAG_PATTERNS)

    escaped = re.escape(flag_format.strip())
    return [rf"\b{escaped}\{{[^{{}}\n]+\}}"] + list(FLAG_PATTERNS)


def find_flags(
    value: str,
    flag_format: str | None = None,
) -> list[str]:
    if not value:
        return []

    flags = []
    patterns = build_flag_patterns(flag_format)

    for pattern in patterns:
        matches = re.findall(pattern, value, flags=re.IGNORECASE)

        for match in matches:
            if match not in flags:
                flags.append(match)

    return flags


def contains_flag(
    value: str,
    flag_format: str | None = None,
) -> bool:
    return bool(find_flags(value, flag_format=flag_format))
