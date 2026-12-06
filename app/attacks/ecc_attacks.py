"""Elliptic Curve Cryptography attacks: Pohlig-Hellman, Smart's anomalous curve, ECDSA nonce reuse."""

import math

from sympy.ntheory import factorint, isprime
from sympy.ntheory.modular import crt

Point = tuple[int, int] | None  # None represents point at infinity O


def ec_add(p1: Point, p2: Point, a: int, p: int) -> Point:
    """Add two points on y^2 = x^3 + ax + b (mod p)."""
    if p1 is None:
        return p2
    if p2 is None:
        return p1

    x1, y1 = p1[0] % p, p1[1] % p
    x2, y2 = p2[0] % p, p2[1] % p

    if x1 == x2:
        if (y1 + y2) % p == 0:
            return None
        num = (3 * x1 * x1 + a) % p
        den = (2 * y1) % p
    else:
        num = (y2 - y1) % p
        den = (x2 - x1) % p

    if den == 0:
        return None
    lam = (num * pow(den, -1, p)) % p
    x3 = (lam * lam - x1 - x2) % p
    y3 = (lam * (x1 - x3) - y1) % p
    return (x3, y3)


def ec_neg(pt: Point, p: int) -> Point:
    if pt is None:
        return None
    return (pt[0] % p, (-pt[1]) % p)


def ec_mul(k: int, pt: Point, a: int, p: int) -> Point:
    """Scalar multiplication k * P on y^2 = x^3 + ax + b (mod p)."""
    if k < 0:
        return ec_mul(-k, ec_neg(pt, p), a, p)
    res: Point = None
    addend = pt
    while k > 0:
        if k & 1:
            res = ec_add(res, addend, a, p)
        addend = ec_add(addend, addend, a, p)
        k >>= 1
    return res


def is_on_curve(pt: Point, a: int, b: int, p: int) -> bool:
    if pt is None:
        return True
    x, y = pt[0] % p, pt[1] % p
    return (y * y - (x * x * x + a * x + b)) % p == 0


def ec_bsgs(
    g: Point,
    q: Point,
    a: int,
    p: int,
    order: int,
    max_steps: int = 200_000,
) -> int | None:
    """Solve k * G = Q on an elliptic curve subgroup of given `order` via BSGS."""
    if q is None:
        return 0
    m = math.isqrt(order) + 1
    if m > max_steps:
        return None

    table: dict[Point, int] = {}
    cur: Point = None
    for j in range(m):
        if cur not in table:
            table[cur] = j
        cur = ec_add(cur, g, a, p)

    step = ec_mul(m, ec_neg(g, p), a, p)
    gamma = q
    for i in range(m + 1):
        if gamma in table:
            k = i * m + table[gamma]
            if k < order and ec_mul(k, g, a, p) == q:
                return k
        gamma = ec_add(gamma, step, a, p)
    return None


def _point_order(g: Point, a: int, p: int, group_order: int, factors: dict[int, int]) -> int:
    order = group_order
    for prime, exp in factors.items():
        for _ in range(exp):
            if order % prime == 0 and ec_mul(order // prime, g, a, p) is None:
                order //= prime
            else:
                break
    return order


def ec_pohlig_hellman(
    g: Point,
    q: Point,
    a: int,
    p: int,
    curve_order: int,
    max_prime_bits: int = 36,
) -> int | None:
    """Solve k * G = Q via Elliptic Curve Pohlig-Hellman when subgroup order is smooth."""
    if p <= 2 or curve_order < 1 or not isprime(p):
        return None
    if g is None:
        return 0 if q is None else None
    if ec_mul(curve_order, g, a, p) is not None:
        return None

    raw_factors = factorint(curve_order)
    group_factors = {int(pr): int(ex) for pr, ex in raw_factors.items()}
    order = _point_order(g, a, p, curve_order, group_factors)
    if order == 1:
        return 0 if q is None else None

    factors = {int(pr): int(ex) for pr, ex in factorint(order).items()}
    moduli: list[int] = []
    remainders: list[int] = []

    for prime, exp in factors.items():
        if prime.bit_length() > max_prime_bits:
            return None

        pe = pow(prime, exp)
        gi = ec_mul(order // prime, g, a, p)
        xi = 0
        cur_p_pow = 1

        for _ in range(exp):
            rem_pt = ec_add(q, ec_neg(ec_mul(xi, g, a, p), p), a, p)
            hk = ec_mul(order // (cur_p_pow * prime), rem_pt, a, p)
            dk = ec_bsgs(gi, hk, a, p, order=prime)
            if dk is None:
                return None
            xi += dk * cur_p_pow
            cur_p_pow *= prime

        moduli.append(pe)
        remainders.append(xi)

    combined = crt(moduli, remainders)
    if combined is None:
        return None
    k = int(combined[0]) % order
    return k if ec_mul(k, g, a, p) == q else None


def _hensel_lift_y(x: int, y0: int, a: int, b: int, p: int) -> int:
    """Lift (x, y0) mod p to (x, y) mod p^2 on y^2 = x^3 + ax + b."""
    p2 = p * p
    f = (y0 * y0 - (x * x * x + a * x + b)) % p2
    df = (2 * y0) % p
    if df == 0:
        raise ValueError("Cannot lift 2-torsion point in Smart's attack.")
    inv_df = pow(df, -1, p)
    t = ((-f // p) * inv_df) % p
    return (y0 + t * p) % p2


def _proj_double(pt: tuple[int, int, int], a: int, mod: int) -> tuple[int, int, int]:
    x1, y1, z1 = pt
    if z1 % mod == 0 or y1 % mod == 0:
        return (0, 1, 0)
    w = (a * z1 * z1 + 3 * x1 * x1) % mod
    s = (y1 * z1) % mod
    b_val = (x1 * y1 * s) % mod
    h = (w * w - 8 * b_val) % mod
    x3 = (2 * h * s) % mod
    y3 = (w * (4 * b_val - h) - 8 * y1 * y1 * s * s) % mod
    z3 = (8 * s * s * s) % mod
    return (x3, y3, z3)


def _proj_add(
    p1: tuple[int, int, int],
    p2: tuple[int, int, int],
    a: int,
    mod: int,
) -> tuple[int, int, int]:
    x1, y1, z1 = p1
    x2, y2, z2 = p2
    if z1 % mod == 0:
        return p2
    if z2 % mod == 0:
        return p1

    u1 = (y2 * z1) % mod
    u2 = (y1 * z2) % mod
    v1 = (x2 * z1) % mod
    v2 = (x1 * z2) % mod

    if v1 == v2:
        if u1 != u2:
            return (0, 1, 0)
        return _proj_double(p1, a, mod)

    u = (u1 - u2) % mod
    v = (v1 - v2) % mod
    v2_sq = (v * v) % mod
    v3 = (v2_sq * v) % mod
    z1z2 = (z1 * z2) % mod
    w = (u * u * z1z2 - v3 - 2 * v2_sq * v2) % mod
    x3 = (v * w) % mod
    y3 = (u * (v2_sq * v2 - w) - v3 * u2) % mod
    z3 = (v3 * z1z2) % mod
    return (x3, y3, z3)


def _proj_mul(k: int, pt: tuple[int, int, int], a: int, mod: int) -> tuple[int, int, int]:
    res = (0, 1, 0)
    addend = pt
    while k > 0:
        if k & 1:
            res = _proj_add(res, addend, a, mod)
        addend = _proj_double(addend, a, mod)
        k >>= 1
    return res


def smart_anomalous_attack(
    g: tuple[int, int] | None,
    q: tuple[int, int] | None,
    a: int,
    b: int,
    p: int,
) -> int | None:
    """
    Smart's attack for anomalous elliptic curves where #E(F_p) == p.

    Lifts G and Q to E(Z/p^2 Z) in projective coordinates, multiplies by p,
    and computes k = phi(p*Q) / phi(p*G) mod p.
    """
    if p < 5 or not isprime(p) or (4 * a * a * a + 27 * b * b) % p == 0:
        return None
    if g is None or not is_on_curve(g, a, b, p):
        return None
    if q is None:
        return 0
    if not is_on_curve(q, a, b, p):
        return None
    if g == q:
        return 1
    if ec_mul(p, g, a, p) is not None or ec_mul(p, q, a, p) is not None:
        return None

    p2 = p * p
    gx_lifted = g[0] % p
    qx_lifted = q[0] % p
    try:
        gy_lifted = _hensel_lift_y(gx_lifted, g[1] % p, a, b, p)
        qy_lifted = _hensel_lift_y(qx_lifted, q[1] % p, a, b, p)
    except ValueError:
        return None

    pg = _proj_mul(p, (gx_lifted, gy_lifted, 1), a % p2, p2)
    pq = _proj_mul(p, (qx_lifted, qy_lifted, 1), a % p2, p2)

    # In E(Z/p^2Z), p*P has X == 0 (mod p) and Y != 0 (mod p); local parameter t = -X/Y mod p^2 = p * u.
    if pg[1] % p == 0 or pq[1] % p == 0 or pg[0] % p != 0 or pq[0] % p != 0:
        return None

    ug = ((-pg[0] * pow(pg[1], -1, p2)) % p2) // p
    uq = ((-pq[0] * pow(pq[1], -1, p2)) % p2) // p
    if ug % p == 0:
        return None

    k = (uq * pow(ug, -1, p)) % p
    return k if ec_mul(k, g, a, p) == q else None


def ecdsa_nonce_reuse(
    n: int,
    r: int,
    s1: int,
    z1: int,
    s2: int,
    z2: int,
) -> dict | None:
    """
    Recover ECDSA nonce k and private key d from two signatures sharing the same r.
    """
    if n <= 1 or r % n == 0 or s1 % n == 0 or s2 % n == 0:
        return None
    s_diff = (s1 - s2) % n
    z_diff = (z1 - z2) % n
    if s_diff == 0 or math.gcd(s_diff, n) != 1 or math.gcd(r, n) != 1:
        return None

    k = (z_diff * pow(s_diff, -1, n)) % n
    d = ((s1 * k - z1) * pow(r, -1, n)) % n
    return {"solved": True, "k": k, "d": d}
