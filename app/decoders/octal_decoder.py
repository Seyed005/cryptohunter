def _parse_octal_tokens(value: str) -> list[int] | None:
    if not value:
        return None

    stripped = value.strip()
    if not stripped:
        return None

    # Space-separated octal bytes support both 2-digit (e.g. '61') and 3-digit (e.g. '103') tokens.
    if " " in stripped:
        parts = stripped.split()
        if not parts:
            return None

        parsed: list[int] = []
        for part in parts:
            if not (2 <= len(part) <= 3) or not all(char in "01234567" for char in part):
                return None
            code = int(part, 8)
            if code > 255:
                return None
            # 2-digit tokens in space-separated octal are valid for printable ASCII (040..077).
            if len(part) == 2 and not (0o40 <= code <= 0o77):
                return None
            parsed.append(code)
        return parsed

    if len(stripped) % 3 != 0 or not all(char in "01234567" for char in stripped):
        return None

    parsed = []
    for i in range(0, len(stripped), 3):
        code = int(stripped[i:i + 3], 8)
        if code > 255:
            return None
        parsed.append(code)
    return parsed


def is_octal(value: str) -> bool:
    return _parse_octal_tokens(value) is not None


def decode_octal(value: str) -> str:
    if not value:
        raise ValueError("Input cannot be empty.")

    tokens = _parse_octal_tokens(value)
    if tokens is None:
        raise ValueError("Input is not valid octal.")

    try:
        return bytes(tokens).decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError("Unable to decode octal input.") from exc
