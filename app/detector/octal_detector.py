def detect_octal(value: str) -> bool:
    if not value:
        return False

    cleaned = value.replace(" ", "")

    if not cleaned:
        return False

    return (
        all(char in "01234567" for char in cleaned)
        and len(cleaned) % 3 == 0
    )
