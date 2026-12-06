"""PRNG cryptanalysis: LCG parameter recovery and MT19937 state cloning."""

import math
import random


def recover_lcg_params(
    outputs: list[int],
    modulus: int | None = None,
) -> dict | None:
    """
    Recover (m, a, c) for an LCG: X_{n+1} = (a * X_n + c) mod m.

    Requires >= 3 outputs if modulus is known, or >= 5 outputs to recover modulus.
    """
    if modulus is not None:
        if modulus <= 1 or len(outputs) < 3:
            return None
        diffs = [outputs[i + 1] - outputs[i] for i in range(len(outputs) - 1)]
        for i in range(len(diffs) - 1):
            t0 = diffs[i]
            t1 = diffs[i + 1]
            if math.gcd(t0, modulus) == 1:
                a = (t1 * pow(t0, -1, modulus)) % modulus
                c = (outputs[1] - a * outputs[0]) % modulus
                if all((a * outputs[j] + c) % modulus == outputs[j + 1] for j in range(len(outputs) - 1)):
                    return {"m": modulus, "a": a, "c": c}
        return None

    if len(outputs) < 5:
        return None

    diffs = [outputs[i + 1] - outputs[i] for i in range(len(outputs) - 1)]
    zeroes = [
        diffs[i + 2] * diffs[i] - diffs[i + 1] * diffs[i + 1]
        for i in range(len(diffs) - 2)
    ]
    m = 0
    for z in zeroes:
        m = math.gcd(m, abs(z))

    if m <= max(outputs):
        return None

    # Try recovering (a, c) using the recovered modulus m (handling small gcd factors if any).
    for i in range(len(diffs) - 1):
        g = math.gcd(diffs[i], m)
        if g == 1:
            a = (diffs[i + 1] * pow(diffs[i], -1, m)) % m
            c = (outputs[1] - a * outputs[0]) % m
            if all((a * outputs[j] + c) % m == outputs[j + 1] for j in range(len(outputs) - 1)):
                return {"m": m, "a": a, "c": c}

    return None


def predict_lcg_next(
    last_output: int,
    a: int,
    c: int,
    m: int,
    count: int = 1,
) -> list[int]:
    """Generate the next `count` LCG outputs from `last_output`."""
    state = last_output
    results: list[int] = []
    for _ in range(count):
        state = (a * state + c) % m
        results.append(state)
    return results


def _invert_right_shift_xor(value: int, shift: int) -> int:
    result = value
    for _ in range((32 + shift - 1) // shift):
        result = value ^ (result >> shift)
    return result & 0xFFFFFFFF


def _invert_left_shift_xor_mask(value: int, shift: int, mask: int) -> int:
    result = value
    for _ in range((32 + shift - 1) // shift):
        result = value ^ ((result << shift) & mask)
    return result & 0xFFFFFFFF


def untemper_mt19937(y: int) -> int:
    """Invert MT19937 tempering on a single 32-bit output word."""
    y = _invert_right_shift_xor(y, 18)
    y = _invert_left_shift_xor_mask(y, 15, 0xEFC60000)
    y = _invert_left_shift_xor_mask(y, 7, 0x9D2C5680)
    y = _invert_right_shift_xor(y, 11)
    return y & 0xFFFFFFFF


def clone_mt19937(outputs: list[int]) -> random.Random:
    """Reconstruct a Python random.Random instance from 624 consecutive 32-bit outputs."""
    if len(outputs) < 624:
        raise ValueError("Need at least 624 consecutive 32-bit MT19937 outputs.")

    state_words = [untemper_mt19937(val & 0xFFFFFFFF) for val in outputs[:624]]
    rng = random.Random()
    rng.setstate((3, tuple(state_words + [624]), None))
    # Advance through any extra provided outputs so the clone stays synchronized.
    for val in outputs[624:]:
        predicted = rng.getrandbits(32)
        if predicted != (val & 0xFFFFFFFF):
            raise ValueError("Outputs do not match a valid consecutive MT19937 sequence.")
    return rng


def predict_mt19937(outputs: list[int], count: int = 1) -> list[int]:
    """Recover MT19937 state and predict the next `count` 32-bit outputs."""
    rng = clone_mt19937(outputs)
    return [rng.getrandbits(32) for _ in range(count)]
