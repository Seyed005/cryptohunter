def is_ascii(value: str) -> bool:
    if not value:
        return False

    parts = value.split()

    if not parts:
        return False

    try:
        values = [int(part) for part in parts]
    except ValueError:
        return False

    return all(0 <= value <= 127 for value in values)


def decode_ascii(value: str) -> str:
    if not value:
        raise ValueError("Input cannot be empty.")

    if not is_ascii(value):
        raise ValueError("Input is not valid ASCII.")

    parts = value.split()

    try:
        return "".join(chr(int(part)) for part in parts)
    except ValueError as exc:
        raise ValueError("Unable to decode ASCII input.") from exc
