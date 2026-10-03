import re


FLAG_PATTERNS = [
    r"CTF\{[^{}\n]+\}",
    r"FLAG\{[^{}\n]+\}",
    r"flag\{[^{}\n]+\}",
    r"HTB\{[^{}\n]+\}",
    r"THM\{[^{}\n]+\}",
]


def find_flags(value: str) -> list[str]:
    if not value:
        return []

    flags = []

    for pattern in FLAG_PATTERNS:
        matches = re.findall(pattern, value)

        for match in matches:
            if match not in flags:
                flags.append(match)

    return flags


def contains_flag(value: str) -> bool:
    return bool(find_flags(value))
