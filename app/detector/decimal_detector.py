def detect_decimal(value: str) -> bool:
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
