"""Automated RSA and PEM cryptanalysis attacks for CryptoHunter."""

from itertools import combinations
import math

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa as crypto_rsa
from sympy.ntheory import factorint
from sympy.ntheory.modular import crt
from sympy.ntheory.residue_ntheory import nthroot_mod

from app.analyzer.scorer import score_output
from app.flagfinder.flag_finder import contains_flag, find_flags


def int_to_bytes(value: int) -> bytes:
    """Convert a non-negative integer to big-endian bytes."""
    if value < 0:
        raise ValueError("Integer value cannot be negative.")
    if value == 0:
        return b"\x00"
    length = (value.bit_length() + 7) // 8
    return value.to_bytes(length, "big")


def int_to_text(value: int) -> str | None:
    """Decode an integer plaintext to printable UTF-8 text if plausible."""
    if value <= 0:
        return None
    raw = int_to_bytes(value)
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None

    if not text:
        return None
    if all((0x20 <= ord(ch) <= 0x7E) or ch in "\n\r\t" for ch in text):
        return text
    return None


def _iroot(n: int, k: int) -> tuple[int, bool]:
    """Compute exact integer k-th root of n using binary search."""
    if n < 0:
        raise ValueError("n must be non-negative.")
    if n == 0:
        return 0, True
    if k == 1:
        return n, True

    lo = 1
    hi = 1 << ((n.bit_length() + k - 1) // k + 1)
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if pow(mid, k) <= n:
            lo = mid
        else:
            hi = mid - 1
    return lo, pow(lo, k) == n


def _extended_gcd(a: int, b: int) -> tuple[int, int, int]:
    old_r, r = a, b
    old_s, s = 1, 0
    old_t, t = 0, 1
    while r != 0:
        q = old_r // r
        old_r, r = r, old_r - q * r
        old_s, s = s, old_s - q * s
        old_t, t = t, old_t - q * t
    return old_r, old_s, old_t


def _build_success(
    attack: str,
    m: int,
    extra: dict | None = None,
    flag_format: str | None = None,
) -> dict:
    plaintext = int_to_text(m)
    flags = find_flags(plaintext, flag_format=flag_format) if plaintext else []
    result = {
        "solved": True,
        "attack": attack,
        "m": m,
        "plaintext": plaintext,
        "hex": int_to_bytes(m).hex(),
        "flags": flags,
    }
    if extra:
        result.update(extra)
    return result


def parse_pem_public_key(pem_text: str) -> dict | None:
    """Extract (n, e) from a PEM-encoded RSA public key."""
    if "PUBLIC KEY" not in pem_text:
        return None
    try:
        key = serialization.load_pem_public_key(pem_text.encode("utf-8"))
    except (ValueError, TypeError):
        return None
    if not isinstance(key, crypto_rsa.RSAPublicKey):
        return None
    numbers = key.public_numbers()
    return {"n": numbers.n, "e": numbers.e}


def solve_with_factors(
    e: int,
    c: int,
    factors: dict[int, int] | list[int],
    flag_format: str | None = None,
) -> dict | None:
    """Decrypt RSA ciphertext given prime factorization (supports multi-prime & small gcd(e, phi))."""
    if isinstance(factors, list):
        factor_map: dict[int, int] = {}
        for p in factors:
            factor_map[p] = factor_map.get(p, 0) + 1
    else:
        factor_map = factors

    if not factor_map or e < 1 or any(p <= 1 or exp < 1 for p, exp in factor_map.items()):
        return None

    n = 1
    phi = 1
    for p, exp in factor_map.items():
        n *= pow(p, exp)
        phi *= (p - 1) * pow(p, exp - 1)

    if n <= 1 or phi < 1:
        return None

    g = math.gcd(e, phi)
    if g == 1:
        d = pow(e, -1, phi)
        m = pow(c, d, n)
        return _build_success(
            "known_factors",
            m,
            {"p": next(iter(factor_map)), "d": d, "factors": factor_map},
            flag_format=flag_format,
        )

    # Handle small gcd(e, phi) > 1 when all prime exponents are 1.
    if g <= 100 and all(exp == 1 for exp in factor_map.values()):
        primes = list(factor_map.keys())
        per_prime_roots: list[list[int]] = []
        for p in primes:
            roots = nthroot_mod(c % p, e, p, all_roots=True)
            if not roots:
                return None
            per_prime_roots.append(roots[:32])

        # Combine roots across primes via CRT (bounded to prevent exponential blowup) and pick best readable plaintext.
        from itertools import product

        _max_crt_combinations = 4096
        best_m: int | None = None
        best_score = -1.0
        for idx, combo in enumerate(product(*per_prime_roots)):
            if idx >= _max_crt_combinations:
                break
            combined = crt(primes, list(combo))
            if combined is None:
                continue
            cand_m = int(combined[0])
            text = int_to_text(cand_m)
            if text is None:
                continue
            sc = score_output(text, flag_format=flag_format)
            if contains_flag(text, flag_format=flag_format):
                return _build_success(
                    "known_factors_noncoprime_e",
                    cand_m,
                    {"factors": factor_map},
                    flag_format=flag_format,
                )
            if sc > best_score:
                best_score = sc
                best_m = cand_m

        if best_m is not None:
            return _build_success(
                "known_factors_noncoprime_e",
                best_m,
                {"factors": factor_map},
                flag_format=flag_format,
            )

    return None


def solve_with_pq(
    n: int,
    e: int,
    c: int,
    p: int,
    q: int,
    flag_format: str | None = None,
) -> dict | None:
    """Decrypt RSA ciphertext given p and q."""
    if p * q != n:
        return None
    if p == q:
        return solve_with_factors(e, c, {p: 2}, flag_format=flag_format)
    return solve_with_factors(e, c, {p: 1, q: 1}, flag_format=flag_format)


def solve_crt_dp_dq(
    p: int,
    q: int,
    dp: int,
    dq: int,
    c: int,
    flag_format: str | None = None,
) -> dict | None:
    """Decrypt RSA ciphertext using CRT parameters (p, q, dp, dq)."""
    if p <= 1 or q <= 1 or p == q or math.gcd(q, p) != 1:
        return None
    m1 = pow(c, dp, p)
    m2 = pow(c, dq, q)
    qinv = pow(q, -1, p)
    h = (qinv * (m1 - m2)) % p
    m = m2 + h * q
    return _build_success("crt_dp_dq", m, {"p": p, "q": q}, flag_format=flag_format)


def attack_dp_leak(
    n: int,
    e: int,
    c: int,
    dp: int,
    max_e: int = 100_000,
    flag_format: str | None = None,
) -> dict | None:
    """Recover p from leaked dp when e is small (e * dp - 1 = k * (p - 1))."""
    if e <= 1 or e > max_e:
        return None
    ed_minus_1 = e * dp - 1
    for k in range(1, e):
        if ed_minus_1 % k != 0:
            continue
        p = ed_minus_1 // k + 1
        if p > 1 and n % p == 0:
            q = n // p
            res = solve_with_pq(n, e, c, p, q, flag_format=flag_format)
            if res:
                res["attack"] = "dp_leak"
                return res
    return None


def attack_small_e(
    n: int,
    e: int,
    c: int,
    max_k: int = 2000,
    flag_format: str | None = None,
) -> dict | None:
    """Attack small public exponent (m^e < n or small wraparound c + k*n)."""
    if e < 2:
        return None

    root, exact = _iroot(c, e)
    if exact and int_to_text(root) is not None:
        return _build_success("small_e_direct_root", root, flag_format=flag_format)

    if e <= 7:
        for k in range(1, max_k + 1):
            root, exact = _iroot(c + k * n, e)
            if exact:
                text = int_to_text(root)
                if text is not None:
                    return _build_success(
                        "small_e_k_multiple",
                        root,
                        {"k": k},
                        flag_format=flag_format,
                    )
    return None


def attack_wiener(
    n: int,
    e: int,
    c: int,
    flag_format: str | None = None,
) -> dict | None:
    """Wiener's continued-fraction attack for small private exponent d."""
    # Compute continued fraction expansion of e / n and check convergents.
    cf: list[int] = []
    num, den = e, n
    while den:
        q = num // den
        cf.append(q)
        num, den = den, num - q * den

    h0, h1 = 0, 1
    k0, k1 = 1, 0
    for q in cf:
        h = q * h1 + h0
        k = q * k1 + k0
        h0, h1 = h1, h
        k0, k1 = k1, k

        k_cand, d_cand = h, k
        if k_cand == 0 or d_cand <= 1:
            continue
        if (e * d_cand - 1) % k_cand != 0:
            continue

        phi = (e * d_cand - 1) // k_cand
        b = n - phi + 1
        disc = b * b - 4 * n
        if disc < 0:
            continue
        root = math.isqrt(disc)
        if root * root != disc:
            continue
        if (b + root) % 2 != 0:
            continue

        p = (b + root) // 2
        q_prime = (b - root) // 2
        if p > 1 and q_prime > 1 and p * q_prime == n:
            m = pow(c, d_cand, n)
            return _build_success(
                "wiener_small_d",
                m,
                {"p": p, "q": q_prime, "d": d_cand},
                flag_format=flag_format,
            )
    return None


def attack_fermat(
    n: int,
    e: int,
    c: int,
    max_steps: int = 100_000,
    flag_format: str | None = None,
) -> dict | None:
    """Fermat factorization attack when p and q are close."""
    if n % 2 == 0:
        res = solve_with_pq(n, e, c, 2, n // 2, flag_format=flag_format)
        if res:
            res["attack"] = "fermat_even"
            return res

    a = math.isqrt(n)
    if a * a < n:
        a += 1

    for _ in range(max_steps):
        b2 = a * a - n
        b = math.isqrt(b2)
        if b * b == b2:
            p = a - b
            q = a + b
            if p > 1 and q > 1 and p * q == n:
                res = solve_with_pq(n, e, c, p, q, flag_format=flag_format)
                if res:
                    res["attack"] = "fermat_close_primes"
                    return res
                return None
        a += 1
    return None


def attack_pollard_pm1(
    n: int,
    e: int,
    c: int,
    bound: int = 20_000,
    flag_format: str | None = None,
) -> dict | None:
    """Pollard's p-1 factorization attack for smooth (p - 1)."""
    a = 2
    for j in range(2, bound + 1):
        a = pow(a, j, n)
        if j % 64 == 0 or j == bound:
            g = math.gcd(a - 1, n)
            if 1 < g < n:
                res = solve_with_pq(n, e, c, g, n // g, flag_format=flag_format)
                if res:
                    res["attack"] = "pollard_pm1"
                    return res
                return None
    return None


def attack_pollard_rho(
    n: int,
    e: int,
    c: int,
    max_iters: int = 50_000,
    flag_format: str | None = None,
) -> dict | None:
    """Factor small/medium n via sympy.factorint or bounded Pollard's rho."""
    if n.bit_length() <= 105:
        factors = {int(p): int(exp) for p, exp in factorint(n).items()}
        if len(factors) >= 1 and not (len(factors) == 1 and next(iter(factors.values())) == 1):
            res = solve_with_factors(e, c, factors, flag_format=flag_format)
            if res:
                res["attack"] = "factorint"
                return res

    # Bounded Pollard's rho for large n with a small prime factor.
    for seed in (1, 3, 5):
        x = 2
        y = 2
        d = 1
        for _ in range(max_iters):
            x = (x * x + seed) % n
            y = (y * y + seed) % n
            y = (y * y + seed) % n
            d = math.gcd(abs(x - y), n)
            if d > 1:
                break
        if 1 < d < n:
            res = solve_with_pq(n, e, c, d, n // d, flag_format=flag_format)
            if res:
                res["attack"] = "pollard_rho"
                return res
    return None


def attack_common_modulus(
    n: int,
    e1: int,
    c1: int,
    e2: int,
    c2: int,
    flag_format: str | None = None,
) -> dict | None:
    """Common modulus attack when same plaintext is encrypted with coprime e1, e2."""
    if n <= 1 or e1 < 1 or e2 < 1:
        return None

    # If a ciphertext shares a factor with n, factor n directly instead of crashing on modular inverse.
    for ci, ei in ((c1, e1), (c2, e2)):
        g_c = math.gcd(ci, n)
        if 1 < g_c < n:
            res = solve_with_pq(n, ei, ci, g_c, n // g_c, flag_format=flag_format)
            if res:
                res["attack"] = "common_modulus_gcd_factor"
                return res

    g, s1, s2 = _extended_gcd(e1, e2)
    if g != 1:
        return None

    if (s1 < 0 and math.gcd(c1, n) != 1) or (s2 < 0 and math.gcd(c2, n) != 1):
        return None

    part1 = pow(c1, s1, n) if s1 >= 0 else pow(pow(c1, -1, n), -s1, n)
    part2 = pow(c2, s2, n) if s2 >= 0 else pow(pow(c2, -1, n), -s2, n)
    m = (part1 * part2) % n
    return _build_success("common_modulus", m, flag_format=flag_format)


def attack_hastad_broadcast(
    pairs: list[tuple[int, int]],
    e: int,
    flag_format: str | None = None,
) -> dict | None:
    """Hastad's broadcast attack across >= e (n_i, c_i) pairs."""
    if len(pairs) < e or e < 2:
        return None
    moduli = [n for n, _ in pairs[:e]]
    remainders = [c for _, c in pairs[:e]]
    combined = crt(moduli, remainders)
    if combined is None:
        return None
    c_combined = int(combined[0])
    root, exact = _iroot(c_combined, e)
    if exact:
        return _build_success("hastad_broadcast", root, flag_format=flag_format)
    return None


def attack_common_factor(
    mod_cipher_pairs: list[tuple[int, int]],
    e: int,
    flag_format: str | None = None,
) -> list[dict]:
    """Check pairwise gcd(n_i, n_j) across multiple RSA moduli."""
    solutions: list[dict] = []
    for (i, (n1, c1)), (j, (n2, c2)) in combinations(enumerate(mod_cipher_pairs), 2):
        if n1 == n2:
            continue
        g = math.gcd(n1, n2)
        if 1 < g < min(n1, n2):
            for idx, (ni, ci) in ((i, (n1, c1)), (j, (n2, c2))):
                res = solve_with_pq(ni, e, ci, g, ni // g, flag_format=flag_format)
                if res:
                    res["attack"] = "common_factor_gcd"
                    res["key_index"] = idx
                    solutions.append(res)
            if solutions:
                return solutions
    return solutions


def solve_rsa(
    params: dict,
    flag_format: str | None = None,
) -> dict:
    """Run applicable RSA attacks against a parameter dictionary."""
    n = params.get("n")
    e = params.get("e", 65537)
    c = params.get("c")
    p = params.get("p")
    q = params.get("q")
    dp = params.get("dp")
    dq = params.get("dq")

    if p and q and dp and dq and c is not None:
        res = solve_crt_dp_dq(p, q, dp, dq, c, flag_format=flag_format)
        if res:
            return res

    if n and p and q and c is not None:
        res = solve_with_pq(n, e, c, p, q, flag_format=flag_format)
        if res:
            return res

    if n and dp and c is not None:
        res = attack_dp_leak(n, e, c, dp, flag_format=flag_format)
        if res:
            return res

    # Common modulus: (n, e1, c1, e2, c2)
    if n and all(k in params for k in ("e1", "c1", "e2", "c2")):
        res = attack_common_modulus(
            n,
            params["e1"],
            params["c1"],
            params["e2"],
            params["c2"],
            flag_format=flag_format,
        )
        if res:
            return res

    # Multi-recipient broadcast / common factor attacks.
    pairs = params.get("pairs")
    if pairs and len(pairs) >= 2:
        if e and len(pairs) >= e:
            res = attack_hastad_broadcast(pairs, e, flag_format=flag_format)
            if res:
                return res
        cf_results = attack_common_factor(pairs, e, flag_format=flag_format)
        if cf_results:
            return cf_results[0]

    if not (n and c is not None):
        return {"solved": False, "error": "Insufficient RSA parameters (need n and c)."}

    attacks = [
        lambda: attack_small_e(n, e, c, flag_format=flag_format),
        lambda: attack_wiener(n, e, c, flag_format=flag_format),
        lambda: attack_fermat(n, e, c, flag_format=flag_format),
        lambda: attack_pollard_pm1(n, e, c, flag_format=flag_format),
        lambda: attack_pollard_rho(n, e, c, flag_format=flag_format),
    ]
    for attack_fn in attacks:
        res = attack_fn()
        if res and res.get("solved"):
            return res

    return {"solved": False, "error": "No implemented RSA attack succeeded on these parameters."}
