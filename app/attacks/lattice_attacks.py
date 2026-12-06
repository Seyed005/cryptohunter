"""LLL Lattice Reduction and attacks: Knapsack, Coppersmith small roots, Biased-Nonce ECDSA."""

from decimal import Decimal, localcontext
import math

import sympy as sp

from app.attacks.rsa_attacks import int_to_text
from app.flagfinder.flag_finder import find_flags


_MAX_LLL_DIM = 90
_MAX_LLL_DIGITS = 4000


def lll_reduce(basis: list[list[int]], delta: float = 0.75) -> list[list[int]]:
    """
    Fast integer LLL lattice basis reduction using C-backed Decimal GSO with
    dynamic precision and lazy Gram-Schmidt updates.
    """
    if not basis:
        return []
    if not (0.25 < delta < 1.0):
        raise ValueError("LLL delta must be in (0.25, 1.0).")

    n = len(basis)
    if n > _MAX_LLL_DIM:
        raise ValueError(f"Lattice dimension {n} exceeds safety limit ({_MAX_LLL_DIM}).")

    m_cols = len(basis[0])
    if m_cols == 0:
        return [list(r) for r in basis]
    if any(len(row) != m_cols for row in basis):
        raise ValueError("All lattice basis rows must have equal length.")

    b = [[int(x) for x in row] for row in basis]
    max_abs = max((abs(x) for row in b for x in row), default=1)
    max_digits = len(str(max_abs)) if max_abs > 0 else 1
    if max_digits > _MAX_LLL_DIGITS:
        raise ValueError(f"Lattice entry size ({max_digits} digits) exceeds limit ({_MAX_LLL_DIGITS}).")

    prec = max(120, max_digits * 2 + 100)

    with localcontext() as ctx:
        ctx.prec = prec
        delta_d = Decimal(str(delta))
        half_d = Decimal("0.5")

        ortho: list[list[Decimal]] = [[Decimal(0)] * m_cols for _ in range(n)]
        mu: list[list[Decimal]] = [[Decimal(0)] * n for _ in range(n)]
        norms: list[Decimal] = [Decimal(0)] * n

        def _compute_gso_row(i: int) -> None:
            row = [Decimal(x) for x in b[i]]
            for j in range(i):
                nj = norms[j]
                if nj == 0:
                    mu[i][j] = Decimal(0)
                else:
                    dot_val = sum(row[c] * ortho[j][c] for c in range(m_cols))
                    mu_ij = dot_val / nj
                    mu[i][j] = mu_ij
                    if mu_ij != 0:
                        oj = ortho[j]
                        for c in range(m_cols):
                            row[c] -= mu_ij * oj[c]
            ortho[i] = row
            norms[i] = sum(v * v for v in row)

        _compute_gso_row(0)
        gso_valid = 1
        k = 1
        while k < n:
            while gso_valid <= k:
                _compute_gso_row(gso_valid)
                gso_valid += 1

            for j in range(k - 1, -1, -1):
                mu_kj = mu[k][j]
                if abs(mu_kj) > half_d:
                    q = int(mu_kj.to_integral_value())
                    if q != 0:
                        bj = b[j]
                        bk = b[k]
                        for c in range(m_cols):
                            bk[c] -= q * bj[c]
                        q_d = Decimal(q)
                        mu[k][j] -= q_d
                        for l in range(j):
                            mu[k][l] -= q_d * mu[j][l]

            lhs = norms[k]
            rhs = (delta_d - mu[k][k - 1] * mu[k][k - 1]) * norms[k - 1]
            if lhs >= rhs:
                k += 1
            else:
                b[k], b[k - 1] = b[k - 1], b[k]
                _compute_gso_row(k - 1)
                _compute_gso_row(k)
                gso_valid = min(gso_valid, k + 1)
                k = max(k - 1, 1)

    return b


def solve_knapsack_lll(
    weights: list[int],
    target_sum: int,
    flag_format: str | None = None,
) -> dict | None:
    """
    Solve Merkle-Hellman Knapsack / Subset-Sum via Lagarias-Odlyzko CJLOSS LLL embedding.
    """
    n = len(weights)
    if n == 0:
        return None

    scale = math.isqrt(n) + 1
    dim = n + 1
    basis = [[0] * dim for _ in range(dim)]

    for i in range(n):
        basis[i][i] = 2
        basis[i][n] = scale * weights[i]

    for i in range(n):
        basis[n][i] = 1
    basis[n][n] = scale * target_sum

    reduced = lll_reduce(basis)

    for row in reduced:
        if row[n] != 0:
            continue
        # Candidate solutions have entries in {-1, +1} corresponding to x_i in {0, 1}.
        for sign in (1, -1):
            bits = []
            valid = True
            for val in row[:n]:
                v = val * sign
                if v == 1:
                    bits.append(0)
                elif v == -1:
                    bits.append(1)
                else:
                    valid = False
                    break
            if valid and sum(b * w for b, w in zip(bits, weights)) == target_sum:
                bit_str = "".join(str(b) for b in bits)
                text = None
                if len(bit_str) % 8 == 0:
                    try:
                        raw = int(bit_str, 2).to_bytes(len(bit_str) // 8, "big")
                        dec = raw.decode("utf-8")
                        if all((0x20 <= ord(ch) <= 0x7E) or ch in "\n\r\t" for ch in dec):
                            text = dec
                    except (ValueError, UnicodeDecodeError):
                        pass
                return {
                    "solved": True,
                    "attack": "knapsack_lll",
                    "bits": bits,
                    "bit_string": bit_str,
                    "plaintext": text,
                    "flags": find_flags(text, flag_format=flag_format) if text else [],
                }
    return None


def coppersmith_univariate(
    coeffs_asc: list[int],
    n: int,
    x_bound: int,
    m: int = 3,
    t: int | None = None,
) -> list[int]:
    """
    Howgrave-Graham / Coppersmith small roots solver for monic polynomial f(x) = 0 (mod n).

    `coeffs_asc` gives coefficients [c_0, c_1, ..., c_d] of c_0 + c_1*x + ... + c_d*x^d.
    """
    x = sp.Symbol("x")
    d = len(coeffs_asc) - 1
    if d < 1 or n <= 1 or x_bound < 1:
        return []

    lead = coeffs_asc[d] % n
    if lead == 0 or math.gcd(lead, n) != 1:
        return []
    if lead != 1:
        inv_lead = pow(lead, -1, n)
        coeffs_asc = [(c * inv_lead) % n for c in coeffs_asc]

    f_poly = sp.Poly(sum(c * (x ** i) for i, c in enumerate(coeffs_asc)), x, domain="ZZ")
    if t is None:
        t = d

    dim = d * m + t
    if dim > _MAX_LLL_DIM:
        return []
    shift_polys: list[sp.Poly] = []
    for i in range(m):
        f_pow = sp.Poly(1, x, domain="ZZ") if i == 0 else f_poly ** i
        n_pow = pow(n, m - i)
        for j in range(d):
            g = sp.Poly((x ** j) * n_pow, x, domain="ZZ") * f_pow
            shift_polys.append(g)

    f_m = f_poly ** m
    for j in range(t):
        shift_polys.append(sp.Poly(x ** j, x, domain="ZZ") * f_m)

    basis: list[list[int]] = []
    x_powers = [pow(x_bound, col) for col in range(dim)]
    for poly in shift_polys:
        all_c = list(reversed(poly.all_coeffs()))
        row = [
            (int(all_c[col]) if col < len(all_c) else 0) * x_powers[col]
            for col in range(dim)
        ]
        basis.append(row)

    reduced = lll_reduce(basis)
    roots_found: list[int] = []

    for row in reduced[:3]:
        # Unscale by X^col to recover integer polynomial h(x).
        h_coeffs_asc = [row[col] // x_powers[col] for col in range(dim)]
        while h_coeffs_asc and h_coeffs_asc[-1] == 0:
            h_coeffs_asc.pop()
        if len(h_coeffs_asc) <= 1:
            continue

        h_poly = sp.Poly(sum(c * (x ** i) for i, c in enumerate(h_coeffs_asc)), x, domain="ZZ")
        for fac, _mult in h_poly.factor_list()[1]:
            if fac.degree() == 1:
                a_c, b_c = (int(v) for v in fac.all_coeffs())
                if a_c != 0 and b_c % a_c == 0:
                    r_int = -b_c // a_c
                    if abs(r_int) <= x_bound and int(f_poly.eval(r_int)) % n == 0:
                        if r_int not in roots_found:
                            roots_found.append(r_int)

    return roots_found


def coppersmith_rsa_stereotyped(
    n: int,
    e: int,
    c: int,
    prefix: bytes,
    unknown_bytes: int,
    suffix: bytes = b"",
    flag_format: str | None = None,
) -> dict | None:
    """
    Recover unknown middle/suffix bytes in RSA when prefix (and optional suffix) is known.
    """
    if n <= 1 or e < 2 or unknown_bytes < 1 or unknown_bytes > 64:
        return None
    total_bits = unknown_bytes * 8
    x_bound = 1 << total_bits
    suffix_shift = 1 << (len(suffix) * 8)

    if math.gcd(suffix_shift, n) != 1:
        return None

    m0 = int.from_bytes(prefix, "big") * (1 << ((unknown_bytes + len(suffix)) * 8)) + (
        int.from_bytes(suffix, "big") if suffix else 0
    )

    m_param = 3 if e <= 3 else 2
    # Enforce the lattice dimension cap before any polynomial expansion.
    if e * m_param + e > _MAX_LLL_DIM:
        return None

    m0_mod = m0 % n
    shift_mod = suffix_shift % n
    # Expand (m0 + suffix_shift * x)^e - c mod n via modular binomial arithmetic.
    coeffs_asc = [
        (math.comb(e, k) * pow(m0_mod, e - k, n) * pow(shift_mod, k, n)) % n
        for k in range(e + 1)
    ]
    coeffs_asc[0] = (coeffs_asc[0] - (c % n)) % n

    roots = coppersmith_univariate(coeffs_asc, n, x_bound=x_bound, m=m_param, t=e)
    for r in roots:
        if 0 <= r < x_bound:
            m_full = m0 + suffix_shift * r
            if pow(m_full, e, n) == c % n:
                text = int_to_text(m_full)
                return {
                    "solved": True,
                    "attack": "coppersmith_stereotyped_rsa",
                    "m": m_full,
                    "unknown_int": r,
                    "plaintext": text,
                    "flags": find_flags(text, flag_format=flag_format) if text else [],
                }
    return None


def solve_biased_nonce_ecdsa(
    n: int,
    signatures: list[tuple[int, int, int]],
    bias_bits: int,
) -> dict | None:
    """
    Recover ECDSA private key d from signatures (r, s, z) whose nonces satisfy k < n / 2^bias_bits.
    """
    m = len(signatures)
    if m < 3 or n <= 2 or bias_bits < 1 or m + 2 > _MAX_LLL_DIM:
        return None

    bound = max(1, n >> bias_bits)
    scale = 1 << bias_bits
    dim = m + 2
    basis = [[0] * dim for _ in range(dim)]

    for i, (r, s, z) in enumerate(signatures):
        if s % n == 0 or math.gcd(s, n) != 1:
            return None
        s_inv = pow(s, -1, n)
        t_i = (s_inv * r) % n
        u_i = (s_inv * z) % n
        basis[i][i] = n * scale
        basis[m][i] = t_i * scale
        basis[m + 1][i] = u_i * scale

    basis[m][m] = 1
    basis[m + 1][m + 1] = n

    reduced = lll_reduce(basis)

    r0, s0, z0 = signatures[0]
    for row in reduced:
        # Recover candidate d from row[m] (or -row[m]) and verify against signature 0.
        for sign in (1, -1):
            d_cand = (row[m] * sign) % n
            if d_cand == 0:
                continue
            k0 = (pow(s0, -1, n) * (z0 + r0 * d_cand)) % n
            if 0 < k0 <= bound * 2:
                # Verify all signatures have small nonces for d_cand.
                if all(0 < ((pow(si, -1, n) * (zi + ri * d_cand)) % n) <= bound * 2 for ri, si, zi in signatures):
                    return {"solved": True, "attack": "ecdsa_biased_nonce_hnp", "d": d_cand}

    return None
