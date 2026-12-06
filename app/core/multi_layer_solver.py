from app.analyzer.analyzer import analyze
from app.flagfinder.flag_finder import find_flags


def solve_layers(
    value: str,
    max_depth: int = 5,
    include_ciphers: bool = True,
    flag_format: str | None = None,
) -> list[dict]:
    if not value:
        raise ValueError("Input cannot be empty.")

    if max_depth < 0:
        raise ValueError("Maximum depth cannot be negative.")

    current = value
    history = []

    visited = set()

    for depth in range(max_depth):
        if current in visited:
            break

        visited.add(current)

        # Check the current value for flags before decoding.
        flags = find_flags(current, flag_format=flag_format)

        if flags:
            history.append({
                "depth": depth,
                "input": current,
                "encoding": None,
                "output": current,
                "score": 100.0,
                "flags": flags,
            })
            break

        if include_ciphers and flag_format is None:
            results = analyze(current)
        else:
            results = analyze(
                current,
                include_ciphers=include_ciphers,
                flag_format=flag_format,
            )

        if not results:
            break

        best = results[0]
        output = best["output"]

        # Check the decoded output for flags.
        flags = find_flags(output, flag_format=flag_format)

        history.append({
            "depth": depth,
            "input": current,
            "encoding": best["encoding"],
            "output": output,
            "score": best["score"],
            "flags": flags,
        })

        if flags:
            break

        if output == current:
            break

        current = output

    return history
