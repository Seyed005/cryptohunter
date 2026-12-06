from pathlib import Path


def extract_strings(
    file_path: str,
    min_length: int = 4,
    max_bytes: int = 10_000_000,
) -> list[str]:
    if not file_path:
        raise ValueError("File path cannot be empty.")

    if min_length < 1:
        raise ValueError("Minimum length must be at least 1.")

    if max_bytes < 1:
        raise ValueError("Maximum bytes must be at least 1.")

    path = Path(file_path)

    if not path.exists():
        raise FileNotFoundError(f"File not found: {file_path}")

    if not path.is_file():
        raise ValueError(f"Path is not a file: {file_path}")

    with path.open("rb") as fp:
        data = fp.read(max_bytes)

    strings = []
    current = []

    for byte in data:
        if 0x20 <= byte <= 0x7E:
            current.append(chr(byte))
        else:
            if len(current) >= min_length:
                strings.append("".join(current))
            current = []

    if len(current) >= min_length:
        strings.append("".join(current))

    return strings
