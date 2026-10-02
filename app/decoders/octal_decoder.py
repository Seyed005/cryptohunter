def is_octal(value: str) -> bool:
    if not value:
        return False

    cleaned = value.replace(" ", "")

    if not cleaned:
        return False

    return all(char in "01234567" for char in cleaned) and len(cleaned) % 3 == 0


def decode_octal(value: str) -> str:
    if not value:
        raise ValueError("Input cannot be empty.")

    if not is_octal(value):
        raise ValueError("Input is not valid octal.")

    cleaned = value.replace(" ", "")

    try:
        return "".join(
            chr(int(cleaned[i:i + 3], 8))
            for i in range(0, len(cleaned), 3)
        )
    except ValueError as exc:
        raise ValueError("Unable to decode octal input.") from exc
