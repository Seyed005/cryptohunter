"""Discrete Logarithm attacks: Baby-Step Giant-Step and Pohlig-Hellman."""

import math

from sympy.ntheory import factorint, isprime
from sympy.ntheory.modular import crt


def bsgs(
    g: int,
    h: int,
    p: int,
    order: int | None = None,
    max_steps: int = 1_000_000,
) -> int | None:
    """
    Solve g^x = h (mod p) using Baby-Step Giant-Step.

    Returns x if found within max_steps, else None.
    """
    if p <= 2:
        return None
    g %= p
    h %= p
    if h == 1:
        return 0
    if g == 0:
        return 1 if h == 0 else None
    if math.gcd(g, p) != 1:
        return None

    group_order = order if order is not None else (p - 1)
    if group_order < 1:
        return None
    m = math.isqrt(group_order) + 1
    if m > max_steps:
        return None

    table: dict[int, int] = {}
    cur = 1
    for j in range(m):
        if cur not in table:
            table[cur] = j
        cur = (cur * g) % p

    g_inv_m = pow(pow(g, -1, p), m, p)
    gamma = h
    for i in range(m + 1):
        if gamma in table:
            x = i * m + table[gamma]
            if pow(g, x, p) == h:
                return x
        gamma = (gamma * g_inv_m) % p

    return None


def _element_order(g: int, p: int, group_factors: dict[int, int]) -> int:
    """Compute exact multiplicative order of g mod p given factorization of p - 1."""
    order = p - 1
    for prime, exp in group_factors.items():
        for _ in range(exp):
            if order % prime == 0 and pow(g, order // prime, p) == 1:
                order //= prime
            else:
                break
    return order


def pohlig_hellman(
    g: int,
    h: int,
    p: int,
    max_prime_factor_bits: int = 40,
) -> int | None:
    """
    Solve g^x = h (mod p) using Pohlig-Hellman when ord(g) is smooth.
    """
    if p <= 2 or not isprime(p):
        return None
    g %= p
    h %= p
    if h == 1:
        return 0
    if g == 0 or h == 0 or math.gcd(g, p) != 1:
        return None

    group_order = p - 1
    if group_order.bit_length() > 256:
        raw_factors = factorint(group_order, limit=1 << 20)
        rem = group_order
        for prime, exp in raw_factors.items():
            rem //= pow(int(prime), int(exp))
        if rem > 1 and rem.bit_length() > max_prime_factor_bits:
            return None
    else:
        raw_factors = factorint(group_order)

    group_factors = {int(prime): int(exp) for prime, exp in raw_factors.items()}
    order = _element_order(g % p, p, group_factors)
    if order == 1:
        return 0 if h % p == 1 else None

    factors = {int(prime): int(exp) for prime, exp in factorint(order).items()}
    moduli: list[int] = []
    remainders: list[int] = []

    for prime, exp in factors.items():
        if prime.bit_length() > max_prime_factor_bits:
            return None

        pe = pow(prime, exp)
        gi = pow(g, order // prime, p)
        xi = 0
        cur_p_pow = 1

        for _ in range(exp):
            hk = pow((h * pow(g, -xi, p)) % p, order // (cur_p_pow * prime), p)
            dk = bsgs(gi, hk, p, order=prime)
            if dk is None:
                return None
            xi += dk * cur_p_pow
            cur_p_pow *= prime

        moduli.append(pe)
        remainders.append(xi)

    combined = crt(moduli, remainders)
    if combined is None:
        return None

    x = int(combined[0])
    if pow(g, x, p) == h % p:
        return x
    return None
