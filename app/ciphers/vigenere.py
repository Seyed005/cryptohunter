"""Vigenere cipher and automated Index-of-Coincidence breaker."""

import math

from app.analyzer.scorer import _ENGLISH_FREQ, score_output
from app.flagfinder.flag_finder import contains_flag


def vigenere_decrypt(text: str, key: str) -> str:
    """Decrypt text with a Vigenere alphabetic key."""
    if not text:
        raise ValueError("Input cannot be empty.")
    clean_key = "".join(ch.lower() for ch in key if "a" <= ch.lower() <= "z")
    if not clean_key:
        raise ValueError("Key must contain at least one alphabetic character.")

    result: list[str] = []
    key_idx = 0
    key_len = len(clean_key)

    for ch in text:
        if "A" <= ch <= "Z":
            shift = ord(clean_key[key_idx % key_len]) - ord("a")
            result.append(chr(ord("A") + (ord(ch) - ord("A") - shift) % 26))
            key_idx += 1
        elif "a" <= ch <= "z":
            shift = ord(clean_key[key_idx % key_len]) - ord("a")
            result.append(chr(ord("a") + (ord(ch) - ord("a") - shift) % 26))
            key_idx += 1
        else:
            result.append(ch)

    return "".join(result)


def vigenere_encrypt(text: str, key: str) -> str:
    """Encrypt text with a Vigenere alphabetic key."""
    if not text:
        raise ValueError("Input cannot be empty.")
    clean_key = "".join(ch.lower() for ch in key if "a" <= ch.lower() <= "z")
    if not clean_key:
        raise ValueError("Key must contain at least one alphabetic character.")

    result: list[str] = []
    key_idx = 0
    key_len = len(clean_key)

    for ch in text:
        if "A" <= ch <= "Z":
            shift = ord(clean_key[key_idx % key_len]) - ord("a")
            result.append(chr(ord("A") + (ord(ch) - ord("A") + shift) % 26))
            key_idx += 1
        elif "a" <= ch <= "z":
            shift = ord(clean_key[key_idx % key_len]) - ord("a")
            result.append(chr(ord("a") + (ord(ch) - ord("a") + shift) % 26))
            key_idx += 1
        else:
            result.append(ch)

    return "".join(result)


def _index_of_coincidence(letters: list[int]) -> float:
    n = len(letters)
    if n < 2:
        return 0.0
    counts = [0] * 26
    for idx in letters:
        counts[idx] += 1
    return sum(c * (c - 1) for c in counts) / (n * (n - 1))


def _best_shift_for_column(column: list[int]) -> list[int]:
    total = len(column)
    if total == 0:
        return [0]

    scored: list[tuple[float, int]] = []
    for shift in range(26):
        ll = 0.0
        for val in column:
            dec_ch = chr(ord("a") + (val - shift) % 26)
            ll += math.log(_ENGLISH_FREQ[dec_ch])
        scored.append((ll, shift))

    scored.sort(key=lambda item: item[0], reverse=True)
    return [shift for _, shift in scored[:2]]


def break_vigenere(
    text: str,
    max_key_len: int = 12,
    top_n: int = 2,
    flag_format: str | None = None,
) -> list[dict]:
    """Automatically break Vigenere cipher using IoC and frequency analysis."""
    letters = [
        ord(ch.lower()) - ord("a")
        for ch in text
        if "a" <= ch.lower() <= "z"
    ]
    if len(letters) < 20:
        return []

    max_len = min(max_key_len, len(letters) // 5)
    if max_len < 2:
        return []

    ioc_scores: list[tuple[float, int]] = []
    for klen in range(2, max_len + 1):
        iocs = [
            _index_of_coincidence(letters[offset::klen])
            for offset in range(klen)
        ]
        avg_ioc = sum(iocs) / len(iocs)
        # Higher IoC indicates monoalphabetic columns; lightly prefer shorter keys on ties.
        ioc_scores.append((avg_ioc - klen * 0.0008, klen))

    ioc_scores.sort(key=lambda item: item[0], reverse=True)

    candidates: list[dict] = []
    seen_outputs: set[str] = set()
    for _, klen in ioc_scores[:5]:
        col_top_shifts = [
            _best_shift_for_column(letters[offset::klen])
            for offset in range(klen)
        ]
        shifts = [choices[0] for choices in col_top_shifts]
        key = "".join(chr(ord("a") + s) for s in shifts)
        if len(set(key)) == 1:
            continue

        plaintext = vigenere_decrypt(text, key)
        best_score = score_output(plaintext, flag_format=flag_format)

        # Single-column coordinate polish using full-text scoring (catches short-column ties).
        for idx, choices in enumerate(col_top_shifts):
            if len(choices) < 2:
                continue
            alt_shifts = list(shifts)
            alt_shifts[idx] = choices[1]
            alt_key = "".join(chr(ord("a") + s) for s in alt_shifts)
            alt_pt = vigenere_decrypt(text, alt_key)
            alt_score = score_output(alt_pt, flag_format=flag_format)
            if alt_score > best_score:
                shifts = alt_shifts
                key = alt_key
                plaintext = alt_pt
                best_score = alt_score

        if plaintext in seen_outputs:
            continue
        seen_outputs.add(plaintext)

        if contains_flag(plaintext, flag_format=flag_format) or best_score >= 75.0:
            candidates.append({
                "key": key,
                "output": plaintext,
                "score": best_score,
            })

    candidates.sort(key=lambda item: item["score"], reverse=True)
    return candidates[:top_n]
