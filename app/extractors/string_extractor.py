from pathlib import Path


def extract_strings(
    file_path: str,
    min_length: int = 4,
) -> list[str]:
    if not file_path:
        raise ValueError("File path cannot be empty.")

    if min_length < 1:
        raise ValueError("Minimum length must be at least 1.")

    path = Path(file_path)

    if not path.exists():
        raise FileNotFoundError(f"File not found: {file_path}")

    if not path.is_file():
        raise ValueError(f"Path is not a file: {file_path}")

    data = path.read_bytes()
    text = data.decode("latin-1")

    strings = []
    current = []

    for char in text:
        if char.isprintable() and char not in "\r\n\t":
            current.append(char)
        else:
            if len(current) >= min_length:
                strings.append("".join(current))
            current = []

    if len(current) >= min_length:
        strings.append("".join(current))

    return strings
