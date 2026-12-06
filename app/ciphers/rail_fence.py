"""Rail Fence transposition cipher and automated key brute-forcer."""

from app.analyzer.scorer import score_output
from app.flagfinder.flag_finder import contains_flag


def rail_fence_decrypt(text: str, rails: int) -> str:
    """Decrypt text encrypted with a Rail Fence cipher of `rails` rows."""
    if not text:
        raise ValueError("Input cannot be empty.")
    if rails < 2:
        raise ValueError("Rails must be at least 2.")

    n = len(text)
    if rails >= n:
        return text

    # Trace zig-zag row indices for each character position.
    pattern: list[int] = []
    row = 0
    direction = 1
    for _ in range(n):
        pattern.append(row)
        if row == 0:
            direction = 1
        elif row == rails - 1:
            direction = -1
        row += direction

    counts = [pattern.count(r) for r in range(rails)]
    rail_slices: list[list[str]] = []
    pos = 0
    for count in counts:
        rail_slices.append(list(text[pos:pos + count]))
        pos += count

    rail_indices = [0] * rails
    result: list[str] = []
    for r in pattern:
        result.append(rail_slices[r][rail_indices[r]])
        rail_indices[r] += 1

    return "".join(result)


def break_rail_fence(
    text: str,
    max_rails: int = 10,
    top_n: int = 2,
    flag_format: str | None = None,
) -> list[dict]:
    """Brute-force Rail Fence key counts and rank high-scoring outputs."""
    if len(text) < 6:
        return []

    upper = min(max_rails, len(text) // 2)
    if upper < 2:
        return []

    candidates: list[dict] = []
    seen: set[str] = set()
    for rails in range(2, upper + 1):
        decoded = rail_fence_decrypt(text, rails)
        if decoded == text or decoded in seen:
            continue
        seen.add(decoded)

        score = score_output(decoded, flag_format=flag_format)
        if contains_flag(decoded, flag_format=flag_format) or score >= 76.0:
            candidates.append({
                "rails": rails,
                "output": decoded,
                "score": score,
            })

    candidates.sort(key=lambda item: item["score"], reverse=True)
    return candidates[:top_n]
