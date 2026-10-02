def is_binary(value: str) -> bool:
    if not value:
        return False

    cleaned = value.replace(" ", "")

    if not cleaned:
        return False

    return all(char in "01" for char in cleaned) and len(cleaned) % 8 == 0


def decode_binary(value: str) -> str:
    if not value:
        raise ValueError("Input cannot be empty.")

    if not is_binary(value):
        raise ValueError("Input is not valid binary.")

    cleaned = value.replace(" ", "")

    try:
        result = "".join(
            chr(int(cleaned[i:i + 8], 2))
            for i in range(0, len(cleaned), 8)
        )
        return result
    except ValueError as exc:
        raise ValueError("Unable to decode binary input.") from exc
