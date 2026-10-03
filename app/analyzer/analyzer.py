from app.analyzer.detector_registry import detect_encodings
from app.analyzer.decoder_registry import decode_with
from app.analyzer.scorer import score_output


def analyze(value: str) -> list[dict]:
    if not value:
        raise ValueError("Input cannot be empty.")

    matches = detect_encodings(value)
    results = []

    for name in matches:
        try:
            decoded = decode_with(name, value)
            score = score_output(decoded)

            results.append({
                "encoding": name,
                "input": value,
                "output": decoded,
                "score": score,
            })

        except (TypeError, ValueError):
            continue

    results.sort(key=lambda result: result["score"], reverse=True)

    return results
