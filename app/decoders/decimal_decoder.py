def is_decimal(value: str) -> bool:
    if not value:
        return False

    parts = value.split()

    if not parts:
        return False

    try:
        values = [int(part) for part in parts]
    except ValueError:
        return False

    return all(0 <= value <= 255 for value in values)


def decode_decimal(value: str) -> str:
    if not value:
        raise ValueError("Input cannot be empty.")

    if not is_decimal(value):
        raise ValueError("Input is not valid decimal.")

    parts = value.split()

    try:
        return "".join(chr(int(part)) for part in parts)
    except ValueError as exc:
        raise ValueError("Unable to decode decimal input.") from exc
