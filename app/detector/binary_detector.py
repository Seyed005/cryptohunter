def detect_binary(value: str) -> bool:
    if not value:
        return False

    cleaned = value.replace(" ", "")

    if not cleaned:
        return False

    if len(cleaned) % 8 != 0:
        return False

    return all(char in "01" for char in cleaned)
