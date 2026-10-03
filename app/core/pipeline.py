from typing import Callable


def apply_pipeline(
    value: str,
    transformations: list[tuple[str, Callable[[str], str]]],
) -> tuple[str, list[str]]:
    if not value:
        raise ValueError("Input cannot be empty.")

    current = value
    history = [current]

    for name, transform in transformations:
        current = transform(current)
        history.append(current)

    return current, history
