"""XOR cipher utilities and automated single/repeating-key breakers."""

from app.analyzer.scorer import score_output
from app.flagfinder.flag_finder import contains_flag


def xor_bytes(data: bytes, key: bytes) -> bytes:
    """XOR data with a repeating byte key."""
    if not data:
        raise ValueError("Data cannot be empty.")
    if not key:
        raise ValueError("Key cannot be empty.")

    key_len = len(key)
    return bytes(byte ^ key[i % key_len] for i, byte in enumerate(data))


_PRINTABLE_BYTES = frozenset(range(0x20, 0x7F)) | {0x09, 0x0A, 0x0D}


def _is_clean_text(text: str) -> bool:
    if not text:
        return False
    return all(
        (0x20 <= ord(ch) <= 0x7E) or ch in "\n\r\t"
        for ch in text
    )


def _hamming_distance(a: bytes, b: bytes) -> int:
    return sum((x ^ y).bit_count() for x, y in zip(a, b))


def break_single_byte_xor(
    data: bytes,
    top_n: int = 3,
    flag_format: str | None = None,
    min_score: float = 0.0,
) -> list[dict]:
    """Brute-force single-byte XOR keys (1..255) and rank printable UTF-8 candidates."""
    if not data:
        raise ValueError("Data cannot be empty.")

    sample = data[:24]
    candidates: list[dict] = []
    for key in range(1, 256):
        # Fast pre-filter before full XOR & UTF-8 decode.
        if any((b ^ key) not in _PRINTABLE_BYTES for b in sample):
            continue

        xored = bytes(byte ^ key for byte in data)
        try:
            text = xored.decode("utf-8")
        except UnicodeDecodeError:
            continue

        if not _is_clean_text(text):
            continue

        score = score_output(text, flag_format=flag_format)
        if contains_flag(text, flag_format=flag_format) or score >= min_score:
            candidates.append({
                "key": key,
                "key_hex": f"0x{key:02x}",
                "output": text,
                "score": score,
            })

    candidates.sort(key=lambda item: item["score"], reverse=True)
    return candidates[:top_n]


def _estimate_key_sizes(
    data: bytes,
    min_keysize: int = 2,
    max_keysize: int = 24,
    top_sizes: int = 3,
) -> list[int]:
    max_possible = min(max_keysize, len(data) // 2)
    scored: list[tuple[float, int]] = []

    for keysize in range(min_keysize, max_possible + 1):
        blocks = [
            data[i:i + keysize]
            for i in range(0, len(data) - keysize + 1, keysize)
        ]
        if len(blocks) < 2:
            continue

        pair_count = min(len(blocks) - 1, 6)
        distances = [
            _hamming_distance(blocks[i], blocks[i + 1]) / keysize
            for i in range(pair_count)
        ]
        scored.append((sum(distances) / len(distances), keysize))

    scored.sort(key=lambda item: item[0])
    return [size for _, size in scored[:top_sizes]]


def break_repeating_key_xor(
    data: bytes,
    min_keysize: int = 2,
    max_keysize: int = 24,
    top_n: int = 2,
    flag_format: str | None = None,
) -> list[dict]:
    """Attempt to break repeating-key XOR using Hamming distance + column scoring."""
    if len(data) < 20:
        return []

    candidates: list[dict] = []
    seen_outputs: set[str] = set()

    effective_max = min(max_keysize, len(data) // 4)
    if effective_max < min_keysize:
        return []

    for keysize in _estimate_key_sizes(data, min_keysize, effective_max):
        key_bytes = bytearray()
        valid = True

        for col in range(keysize):
            column = data[col::keysize]
            best = break_single_byte_xor(column, top_n=1, flag_format=flag_format)
            if not best:
                valid = False
                break
            key_bytes.append(best[0]["key"])

        if not valid:
            continue

        key = bytes(key_bytes)
        decrypted = xor_bytes(data, key)
        try:
            text = decrypted.decode("utf-8")
        except UnicodeDecodeError:
            continue

        if not _is_clean_text(text) or text in seen_outputs:
            continue

        seen_outputs.add(text)
        score = score_output(text, flag_format=flag_format)
        if contains_flag(text, flag_format=flag_format) or (len(data) >= 32 and score >= 75.0):
            candidates.append({
                "key": key,
                "key_hex": key.hex(),
                "output": text,
                "score": score,
            })

    candidates.sort(key=lambda item: item["score"], reverse=True)
    return candidates[:top_n]
