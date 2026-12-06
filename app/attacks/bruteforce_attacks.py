"""Fast brute-force engines for hashes, salted hashes, XOR keys, weak PRNG seeds, and small RSA."""

from collections.abc import Iterable, Iterator
import hashlib
import itertools
import random
import string

from app.analyzer.scorer import score_output
from app.attacks.hash_attacks import _BUILTIN_CANDIDATES, _algorithms_for_hex_length
from app.flagfinder.flag_finder import contains_flag, find_flags

_CHARSETS = {
    "digits": string.digits,
    "lower": string.ascii_lowercase,
    "upper": string.ascii_uppercase,
    "alpha": string.ascii_letters,
    "alnum": string.ascii_lowercase + string.digits,
    "hex": "0123456789abcdef",
    "ascii": string.ascii_letters + string.digits + "_-!@",
}


_MAX_BRUTEFORCE_ATTEMPTS = 2_000_000
_MAX_SEED_SPAN = 1_000_000


def _mutate_wordlist(words: Iterable[str]) -> Iterator[str]:
    """Stream common CTF rule mutations without holding every variant in memory."""
    seen_base: set[str] = set()
    _max_seen_base = 200_000

    for raw in words:
        w = raw.strip()
        if not w:
            continue
        if w in seen_base:
            continue
        if len(seen_base) < _max_seen_base:
            seen_base.add(w)

        local_seen: set[str] = set()
        for v in (w, w.lower(), w.upper(), w.capitalize()):
            if v not in local_seen:
                local_seen.add(v)
                yield v
        for v in (w.lower(), w.capitalize()):
            for suffix in ("!", "123", "2024", "2025", "2026"):
                cand = v + suffix
                if cand not in local_seen:
                    local_seen.add(cand)
                    yield cand
            for d in range(10):
                cand = f"{v}{d}"
                if cand not in local_seen:
                    local_seen.add(cand)
                    yield cand


def bruteforce_hash(
    target_hash: str,
    wordlist: list[str] | None = None,
    charset: str | None = None,
    max_len: int = 4,
    salt: str = "",
    salt_position: str = "both",
    use_rules: bool = True,
) -> dict:
    """
    Brute-force an unsalted or salted hex hash via wordlist+rules and/or charset search.
    """
    target = target_hash.strip().lower()
    algos = _algorithms_for_hex_length(len(target))
    if not algos:
        return {"cracked": False, "hash": target_hash, "error": "Unsupported hash length."}

    if charset is not None:
        if max_len < 1:
            raise ValueError("max_len must be at least 1.")
        chars = _CHARSETS.get(charset, charset)
        if not chars:
            raise ValueError("Charset cannot be empty.")
        total_space = sum(len(chars) ** l for l in range(1, max_len + 1))
        if total_space > _MAX_BRUTEFORCE_ATTEMPTS:
            raise ValueError(
                f"Brute-force keyspace ({total_space}) exceeds limit ({_MAX_BRUTEFORCE_ATTEMPTS})."
            )
    else:
        chars = ""

    hash_fns = [(algo.upper(), getattr(hashlib, algo)) for algo in algos if hasattr(hashlib, algo)]
    salt_bytes = salt.encode("utf-8") if salt else b""

    def _check_candidate(word_bytes: bytes) -> str | None:
        if not salt_bytes:
            for algo_name, fn in hash_fns:
                if fn(word_bytes).hexdigest() == target:
                    return algo_name
            return None

        positions = ("prefix", "suffix") if salt_position == "both" else (salt_position,)
        for pos in positions:
            payload = (salt_bytes + word_bytes) if pos == "prefix" else (word_bytes + salt_bytes)
            for algo_name, fn in hash_fns:
                if fn(payload).hexdigest() == target:
                    return f"{algo_name} (salt-{pos})"
        return None

    base_words = list(_BUILTIN_CANDIDATES) + (list(wordlist) if wordlist else [])
    candidates = _mutate_wordlist(base_words) if use_rules else base_words

    for word in candidates:
        hit = _check_candidate(word.encode("utf-8"))
        if hit:
            return {
                "cracked": True,
                "hash": target_hash,
                "algorithm": hit,
                "plaintext": word,
                "method": "wordlist_rules" if use_rules else "wordlist",
            }

    if charset:
        for length in range(1, max_len + 1):
            for combo in itertools.product(chars, repeat=length):
                word = "".join(combo)
                hit = _check_candidate(word.encode("utf-8"))
                if hit:
                    return {
                        "cracked": True,
                        "hash": target_hash,
                        "algorithm": hit,
                        "plaintext": word,
                        "method": f"charset_{charset}_len{length}",
                    }

    return {"cracked": False, "hash": target_hash}


def bruteforce_xor_key(
    ciphertext: bytes,
    max_key_len: int = 2,
    charset: str = "alnum",
    crib: bytes | None = None,
    flag_format: str | None = None,
    top_n: int = 3,
) -> list[dict]:
    """
    Brute-force short multi-byte XOR keys (1..3 bytes) over a specified charset or raw bytes.
    """
    if not ciphertext:
        raise ValueError("Ciphertext cannot be empty.")
    if max_key_len < 1 or max_key_len > 3:
        raise ValueError("max_key_len must be between 1 and 3.")

    chars = _CHARSETS.get(charset, charset).encode("utf-8")
    if not chars:
        raise ValueError("Charset cannot be empty.")
    total_space = sum(len(chars) ** l for l in range(1, max_key_len + 1))
    if total_space > _MAX_BRUTEFORCE_ATTEMPTS:
        raise ValueError(
            f"XOR brute-force keyspace ({total_space}) exceeds limit ({_MAX_BRUTEFORCE_ATTEMPTS})."
        )
    hits: list[dict] = []
    sample_len = min(len(ciphertext), 32)
    sample = ciphertext[:sample_len]

    for klen in range(1, max_key_len + 1):
        for key_tuple in itertools.product(chars, repeat=klen):
            # Fast pre-check on sample bytes.
            if any(
                not ((0x20 <= (sample[i] ^ key_tuple[i % klen]) <= 0x7E) or (sample[i] ^ key_tuple[i % klen]) in (9, 10, 13))
                for i in range(sample_len)
            ):
                continue

            dec = bytes(ciphertext[i] ^ key_tuple[i % klen] for i in range(len(ciphertext)))
            if crib and crib not in dec:
                continue

            try:
                text = dec.decode("utf-8")
            except UnicodeDecodeError:
                continue

            if contains_flag(text, flag_format=flag_format):
                key_bytes = bytes(key_tuple)
                return [{
                    "key": key_bytes.decode("utf-8", errors="replace"),
                    "key_hex": key_bytes.hex(),
                    "output": text,
                    "score": score_output(text, flag_format=flag_format),
                }]

            sc = score_output(text, flag_format=flag_format)
            if sc >= 75.0:
                key_bytes = bytes(key_tuple)
                hits.append({
                    "key": key_bytes.decode("utf-8", errors="replace"),
                    "key_hex": key_bytes.hex(),
                    "output": text,
                    "score": sc,
                })

    hits.sort(key=lambda item: item["score"], reverse=True)
    return hits[:top_n]


def bruteforce_weak_seed(
    start_seed: int,
    end_seed: int,
    ciphertext: bytes | None = None,
    expected_randbits32: list[int] | None = None,
    flag_format: str | None = None,
) -> dict | None:
    """
    Brute-force Python random.seed(s) across [start_seed, end_seed] against either
    observed getrandbits(32) outputs or random.randbytes/randint XORed ciphertext.
    """
    if end_seed < start_seed:
        raise ValueError("end_seed must be >= start_seed.")
    if (end_seed - start_seed) > _MAX_SEED_SPAN:
        raise ValueError(f"Seed search range exceeds limit ({_MAX_SEED_SPAN}).")

    for seed in range(start_seed, end_seed + 1):
        rng = random.Random(seed)

        if expected_randbits32:
            if all(rng.getrandbits(32) == val for val in expected_randbits32):
                return {"solved": True, "seed": seed, "method": "weak_seed_randbits32"}
            continue

        if ciphertext:
            # Try both randbytes(n) and [randint(0, 255) for _ in n] modes.
            n = len(ciphertext)
            rng_a = random.Random(seed)
            key_a = rng_a.randbytes(n)
            dec_a = bytes(c ^ k for c, k in zip(ciphertext, key_a))
            if b"CTF{" in dec_a or b"flag{" in dec_a or b"FLAG{" in dec_a or (
                all(0x20 <= b <= 0x7E for b in dec_a) and contains_flag(dec_a.decode("utf-8", errors="ignore"), flag_format)
            ):
                text = dec_a.decode("utf-8", errors="ignore")
                return {
                    "solved": True,
                    "seed": seed,
                    "method": "weak_seed_randbytes",
                    "plaintext": text,
                    "flags": find_flags(text, flag_format=flag_format),
                }

            rng_b = random.Random(seed)
            key_b = bytes(rng_b.randint(0, 255) for _ in range(n))
            dec_b = bytes(c ^ k for c, k in zip(ciphertext, key_b))
            if b"CTF{" in dec_b or b"flag{" in dec_b or b"FLAG{" in dec_b or (
                all(0x20 <= b <= 0x7E for b in dec_b) and contains_flag(dec_b.decode("utf-8", errors="ignore"), flag_format)
            ):
                text = dec_b.decode("utf-8", errors="ignore")
                return {
                    "solved": True,
                    "seed": seed,
                    "method": "weak_seed_randint",
                    "plaintext": text,
                    "flags": find_flags(text, flag_format=flag_format),
                }

    return None


def bruteforce_rsa_small_message(
    n: int,
    e: int,
    c: int,
    max_value: int = 200_000,
    flag_format: str | None = None,
) -> dict | None:
    """Brute-force small integer RSA plaintexts (e.g. PINs / small numeric secrets)."""
    c_mod = c % n
    for m in range(max_value + 1):
        if pow(m, e, n) == c_mod:
            raw = m.to_bytes(max(1, (m.bit_length() + 7) // 8), "big")
            text = raw.decode("utf-8", errors="ignore")
            return {
                "solved": True,
                "attack": "rsa_small_message_bruteforce",
                "m": m,
                "plaintext": text if all(0x20 <= b <= 0x7E for b in raw) else str(m),
                "hex": raw.hex(),
                "flags": find_flags(text, flag_format=flag_format),
            }
    return None
