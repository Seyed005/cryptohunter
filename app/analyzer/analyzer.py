from app.analyzer.decoder_registry import decode_with
from app.analyzer.detector_registry import detect_encodings
from app.analyzer.scorer import score_output
from app.ciphers.atbash import atbash
from app.ciphers.caesar import caesar
from app.ciphers.rail_fence import break_rail_fence
from app.ciphers.rot13 import rot13
from app.ciphers.rot47 import rot47
from app.ciphers.substitution import break_substitution
from app.ciphers.vigenere import break_vigenere
from app.ciphers.xor import break_repeating_key_xor, break_single_byte_xor
from app.decoders.hex_decoder import is_hex
from app.flagfinder.flag_finder import contains_flag


def _cipher_candidates(
    value: str,
    flag_format: str | None = None,
) -> list[dict]:
    """Generate ranked classical cipher and XOR candidates for text or hex input."""
    candidates: list[dict] = []
    input_score = score_output(value, flag_format=flag_format)
    ascii_letters = sum(1 for ch in value if ch.isascii() and ch.isalpha())

    if ascii_letters >= 3:
        rot_out = rot13(value)
        if rot_out != value:
            rot_score = score_output(rot_out, flag_format=flag_format)
            if contains_flag(rot_out, flag_format=flag_format) or rot_score > input_score:
                candidates.append({
                    "encoding": "rot13",
                    "input": value,
                    "output": rot_out,
                    "score": rot_score,
                })

        atbash_out = atbash(value)
        if atbash_out != value:
            atbash_score = score_output(atbash_out, flag_format=flag_format)
            if contains_flag(atbash_out, flag_format=flag_format) or atbash_score > input_score:
                candidates.append({
                    "encoding": "atbash",
                    "input": value,
                    "output": atbash_out,
                    "score": atbash_score,
                })

        caesar_best: list[dict] = []
        for shift in range(1, 26):
            if shift == 13:
                continue
            shifted = caesar(value, -shift)
            score = score_output(shifted, flag_format=flag_format)
            if contains_flag(shifted, flag_format=flag_format) or score > input_score:
                caesar_best.append({
                    "encoding": f"caesar:{shift}",
                    "input": value,
                    "output": shifted,
                    "score": score,
                })
        caesar_best.sort(key=lambda item: item["score"], reverse=True)
        candidates.extend(caesar_best[:2])

        for vig in break_vigenere(value, top_n=1, flag_format=flag_format):
            if contains_flag(vig["output"], flag_format=flag_format) or vig["score"] > input_score + 4.0:
                candidates.append({
                    "encoding": f"vigenere:{vig['key']}",
                    "input": value,
                    "output": vig["output"],
                    "score": vig["score"],
                })

        if ascii_letters >= 45:
            for sub in break_substitution(value, restarts=5, steps=350, flag_format=flag_format):
                if contains_flag(sub["output"], flag_format=flag_format) or sub["score"] > input_score + 6.0:
                    candidates.append({
                        "encoding": "substitution",
                        "input": value,
                        "output": sub["output"],
                        "score": sub["score"],
                    })

    if len(value) >= 5:
        rot47_out = rot47(value)
        if rot47_out != value:
            rot47_score = score_output(rot47_out, flag_format=flag_format)
            if contains_flag(rot47_out, flag_format=flag_format) or rot47_score > max(input_score + 6.0, 74.0):
                candidates.append({
                    "encoding": "rot47",
                    "input": value,
                    "output": rot47_out,
                    "score": rot47_score,
                })

    if len(value) >= 8:
        for rf in break_rail_fence(value, top_n=1, flag_format=flag_format):
            if contains_flag(rf["output"], flag_format=flag_format) or rf["score"] > input_score + 6.0:
                candidates.append({
                    "encoding": f"rail_fence:{rf['rails']}",
                    "input": value,
                    "output": rf["output"],
                    "score": rf["score"],
                })

    # Single-byte & repeating-key XOR on hex payloads and raw text.
    xor_targets: list[tuple[str, bytes]] = []
    stripped = value.strip()
    is_pure_binary = bool(stripped) and all(c in "01" for c in stripped) and len(stripped) % 8 == 0
    if is_hex(stripped) and not is_pure_binary:
        xor_targets.append(("xor_hex", bytes.fromhex(stripped)))

    raw_bytes = value.encode("utf-8")
    if len(raw_bytes) >= 6:
        xor_targets.append(("xor", raw_bytes))

    for prefix, data in xor_targets:
        for hit in break_single_byte_xor(
            data,
            top_n=2,
            flag_format=flag_format,
            min_score=max(75.0, input_score + 5.0),
        ):
            is_flag = contains_flag(hit["output"], flag_format=flag_format)
            if is_flag or len(data) >= 6:
                candidates.append({
                    "encoding": f"{prefix}:{hit['key_hex']}",
                    "input": value,
                    "output": hit["output"],
                    "score": hit["score"],
                })

        for hit in break_repeating_key_xor(
            data,
            top_n=1,
            flag_format=flag_format,
        ):
            if hit["score"] > input_score or contains_flag(hit["output"], flag_format=flag_format):
                candidates.append({
                    "encoding": f"{prefix}_repeating:0x{hit['key_hex']}",
                    "input": value,
                    "output": hit["output"],
                    "score": hit["score"],
                })

    return candidates


def analyze(
    value: str,
    include_ciphers: bool = True,
    flag_format: str | None = None,
) -> list[dict]:
    if not value:
        raise ValueError("Input cannot be empty.")

    matches = detect_encodings(value)
    results = []

    for name in matches:
        try:
            decoded = decode_with(name, value)
            score = score_output(decoded, flag_format=flag_format)

            results.append({
                "encoding": name,
                "input": value,
                "output": decoded,
                "score": score,
            })

        except (TypeError, ValueError):
            continue

    if include_ciphers:
        cipher_results = _cipher_candidates(value, flag_format=flag_format)
        # If structural encodings matched, only keep cipher guesses that find a flag
        # or clearly outperform the structural outputs (avoids Caesar/XOR on raw Base64/Hex ASCII).
        if results:
            best_structural = max(item["score"] for item in results)
            cipher_results = [
                item for item in cipher_results
                if contains_flag(item["output"], flag_format=flag_format)
                or (
                    item["encoding"].startswith("xor_hex")
                    and item["score"] >= best_structural
                )
            ]
        results.extend(cipher_results)

    results.sort(key=lambda result: result["score"], reverse=True)

    return results
