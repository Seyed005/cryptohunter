"""Monoalphabetic substitution cipher breaker via hill-climbing + n-gram scoring."""

import math
import random
import string

from app.analyzer.scorer import _COMMON_BIGRAMS, _ENGLISH_FREQ, score_output
from app.flagfinder.flag_finder import contains_flag

_ENGLISH_ORDER = "etaoinshrdlcumwfgypbvkjxqz"
_BIGRAM_WEIGHTS = {bg: 1.8 for bg in _COMMON_BIGRAMS}
_BIGRAM_WEIGHTS.update({
    "th": 4.2, "he": 4.0, "in": 3.0, "er": 2.8, "an": 2.6,
    "re": 2.4, "on": 2.2, "at": 2.0, "en": 2.0, "nd": 2.0,
    "ti": 2.0, "es": 2.0, "or": 1.9, "te": 1.9, "is": 2.0,
})
_TRIGRAM_WEIGHTS = {
    "the": 6.5, "and": 5.5, "ing": 5.0, "her": 3.5, "hat": 3.5,
    "his": 3.5, "tha": 3.5, "ere": 3.2, "for": 3.5, "ent": 3.2,
    "ion": 4.0, "ter": 3.2, "was": 3.0, "you": 3.0, "ith": 3.5,
    "ver": 2.8, "all": 2.8, "wit": 2.8, "thi": 4.2, "tio": 4.0,
    "ati": 3.5, "con": 3.0, "pro": 3.0, "com": 3.0, "per": 3.0,
    "res": 2.8, "ble": 2.8, "ous": 2.8, "ive": 2.8, "ity": 2.8,
    "ctf": 6.0, "fla": 3.5, "lag": 3.5,
}
_SHORT_WORDS = frozenset({
    "the", "and", "that", "have", "for", "not", "with", "this",
    "from", "flag", "is", "in", "it", "to", "of", "so", "can",
    "are", "was", "were", "been", "will", "would", "could", "should",
    "more", "most", "many", "much", "such", "what", "when", "where",
    "which", "their", "there", "these", "those", "about", "after",
    "before", "other", "than", "then", "also", "into", "only",
    "some", "very", "even", "here", "used", "using", "word", "words",
    "text", "cipher", "crypto", "secret", "english", "ctf", "key",
})


def _score_english_fast(text: str) -> float:
    lower = text.lower()
    score = 0.0
    prev1 = ""
    prev2 = ""
    word_buf: list[str] = []

    for ch in lower:
        if "a" <= ch <= "z":
            score += _ENGLISH_FREQ[ch] * 8.0
            if prev1:
                score += _BIGRAM_WEIGHTS.get(prev1 + ch, 0.0)
                if prev2:
                    score += _TRIGRAM_WEIGHTS.get(prev2 + prev1 + ch, 0.0)
            prev2, prev1 = prev1, ch
            word_buf.append(ch)
        else:
            if word_buf:
                w = "".join(word_buf)
                if w in _SHORT_WORDS:
                    score += 5.0
                word_buf.clear()
            prev2, prev1 = "", ""

    if word_buf and "".join(word_buf) in _SHORT_WORDS:
        score += 5.0
    return score


def apply_substitution(text: str, mapping: str) -> str:
    """Apply a 26-letter lowercase mapping ('a'..'z' -> mapping[0..25]) preserving case."""
    table = str.maketrans(
        string.ascii_lowercase + string.ascii_uppercase,
        mapping + mapping.upper(),
    )
    return text.translate(table)


def break_substitution(
    text: str,
    restarts: int = 10,
    steps: int = 1600,
    flag_format: str | None = None,
) -> list[dict]:
    """Break a monoalphabetic substitution cipher using simulated annealing + n-gram scoring."""
    letters = [ch.lower() for ch in text if "a" <= ch.lower() <= "z"]
    if len(letters) < 40:
        return []

    counts: dict[str, int] = {ch: 0 for ch in string.ascii_lowercase}
    for ch in letters:
        counts[ch] += 1

    cipher_order = sorted(counts.keys(), key=lambda c: counts[c], reverse=True)
    base_map = ["a"] * 26
    for c_ch, e_ch in zip(cipher_order, _ENGLISH_ORDER):
        base_map[ord(c_ch) - ord("a")] = e_ch

    rng = random.Random(42)
    best_overall_text = text
    best_overall_map = "".join(base_map)
    best_overall_score = -float("inf")

    for restart_idx in range(restarts):
        current = list(base_map)
        if restart_idx > 0:
            for _ in range(14):
                i, j = rng.sample(range(26), 2)
                current[i], current[j] = current[j], current[i]

        cur_str = "".join(current)
        cur_text = apply_substitution(text, cur_str)
        cur_score = _score_english_fast(cur_text)

        for step in range(steps):
            i, j = rng.sample(range(26), 2)
            current[i], current[j] = current[j], current[i]
            cand_str = "".join(current)
            cand_text = apply_substitution(text, cand_str)
            cand_score = _score_english_fast(cand_text)

            temp = max(0.05, 3.0 * (1.0 - step / steps))
            delta = cand_score - cur_score
            if delta >= 0 or rng.random() < math.exp(delta / temp):
                cur_score = cand_score
                cur_text = cand_text
                cur_str = cand_str
                if cur_score > best_overall_score:
                    best_overall_score = cur_score
                    best_overall_text = cur_text
                    best_overall_map = cur_str
            else:
                current[i], current[j] = current[j], current[i]

    # Exhaustive 2-opt polish on the best mapping found.
    best_list = list(best_overall_map)
    improved = True
    while improved:
        improved = False
        for i in range(26):
            for j in range(i + 1, 26):
                best_list[i], best_list[j] = best_list[j], best_list[i]
                cand_str = "".join(best_list)
                cand_text = apply_substitution(text, cand_str)
                cand_score = _score_english_fast(cand_text)
                if cand_score > best_overall_score + 1e-9:
                    best_overall_score = cand_score
                    best_overall_text = cand_text
                    best_overall_map = cand_str
                    improved = True
                else:
                    best_list[i], best_list[j] = best_list[j], best_list[i]

    final_score = score_output(best_overall_text, flag_format=flag_format)
    if contains_flag(best_overall_text, flag_format=flag_format) or final_score >= 76.0:
        return [{
            "key": best_overall_map,
            "output": best_overall_text,
            "score": final_score,
        }]
    return []
