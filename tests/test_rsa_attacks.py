import math

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from sympy import nextprime

from app.attacks.rsa_attacks import (
    attack_common_factor,
    attack_common_modulus,
    attack_dp_leak,
    attack_fermat,
    attack_hastad_broadcast,
    attack_pollard_pm1,
    attack_pollard_rho,
    attack_small_e,
    attack_wiener,
    parse_pem_public_key,
    solve_crt_dp_dq,
    solve_rsa,
)


def _bytes_to_int(data: bytes) -> int:
    return int.from_bytes(data, "big")


def test_rsa_small_e_direct_and_pem():
    key = rsa.generate_private_key(public_exponent=3, key_size=1024)
    pub = key.public_key()
    pem = pub.public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("utf-8")
    parsed = parse_pem_public_key(pem)
    assert parsed is not None
    assert parsed["e"] == 3

    m = _bytes_to_int(b"CTF{small_e_rsa}")
    c = pow(m, 3, parsed["n"])
    res = solve_rsa({"n": parsed["n"], "e": 3, "c": c})
    assert res["solved"] is True
    assert res["plaintext"] == "CTF{small_e_rsa}"


def test_rsa_wiener_small_d():
    p = nextprime(1 << 255)
    q = nextprime((1 << 255) + (1 << 200))
    n = int(p * q)
    phi = int((p - 1) * (q - 1))
    d = 173
    while math.gcd(d, phi) != 1:
        d += 2
    e = pow(d, -1, phi)

    m = _bytes_to_int(b"CTF{wiener_attack_works}")
    c = pow(m, e, n)
    res = attack_wiener(n, e, c)
    assert res is not None and res["solved"] is True
    assert res["plaintext"] == "CTF{wiener_attack_works}"


def test_rsa_fermat_close_primes():
    p = int(nextprime(1 << 256))
    q = int(nextprime(p + 1000))
    n = p * q
    e = 65537
    m = _bytes_to_int(b"CTF{fermat_close}")
    c = pow(m, e, n)
    res = attack_fermat(n, e, c)
    assert res is not None and res["plaintext"] == "CTF{fermat_close}"


def test_rsa_pollard_pm1():
    # Construct p where p - 1 is smooth.
    smooth = 1
    for prime in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47):
        smooth *= prime
    k = 1
    while True:
        cand = smooth * k + 1
        if cand.bit_length() >= 80 and cand == int(nextprime(cand - 1)):
            p = cand
            break
        k += 1

    q = int(nextprime(1 << 128))
    n = p * q
    e = 65537
    m = _bytes_to_int(b"CTF{smooth_pm1}")
    c = pow(m, e, n)
    res = attack_pollard_pm1(n, e, c)
    assert res is not None and res["plaintext"] == "CTF{smooth_pm1}"


def test_rsa_factorint_and_noncoprime_e():
    p = int(nextprime(1 << 44))
    q = int(nextprime(1 << 45))
    n = p * q
    e = 2  # gcd(2, phi) > 1
    m = _bytes_to_int(b"CTF{rabin}")
    c = pow(m, e, n)
    res = attack_pollard_rho(n, e, c)
    assert res is not None and res["plaintext"] == "CTF{rabin}"


def test_rsa_dp_leak_and_crt():
    p = int(nextprime(1 << 128))
    q = int(nextprime(1 << 129))
    n = p * q
    e = 65537
    phi = (p - 1) * (q - 1)
    d = pow(e, -1, phi)
    dp = d % (p - 1)
    dq = d % (q - 1)
    m = _bytes_to_int(b"CTF{crt_dp_leak}")
    c = pow(m, e, n)

    crt_res = solve_crt_dp_dq(p, q, dp, dq, c)
    assert crt_res is not None and crt_res["plaintext"] == "CTF{crt_dp_leak}"

    leak_res = attack_dp_leak(n, e, c, dp)
    assert leak_res is not None and leak_res["plaintext"] == "CTF{crt_dp_leak}"


def test_rsa_common_modulus_hastad_and_common_factor():
    p = int(nextprime(1 << 128))
    q = int(nextprime(1 << 129))
    r = int(nextprime(1 << 130))
    n = p * q
    m = _bytes_to_int(b"CTF{multi_key_rsa}")

    # Common modulus
    res_cm = attack_common_modulus(n, 17, pow(m, 17, n), 65537, pow(m, 65537, n))
    assert res_cm is not None and res_cm["plaintext"] == "CTF{multi_key_rsa}"

    # Hastad broadcast e=3
    n1 = int(nextprime(1 << 100) * nextprime(1 << 101))
    n2 = int(nextprime(1 << 102) * nextprime(1 << 103))
    n3 = int(nextprime(1 << 104) * nextprime(1 << 105))
    res_h = attack_hastad_broadcast(
        [(n1, pow(m, 3, n1)), (n2, pow(m, 3, n2)), (n3, pow(m, 3, n3))],
        3,
    )
    assert res_h is not None and res_h["plaintext"] == "CTF{multi_key_rsa}"

    # Common factor gcd(n_a, n_b)
    na = p * q
    nb = p * r
    res_cf = attack_common_factor([(na, pow(m, 65537, na)), (nb, pow(m, 65537, nb))], 65537)
    assert res_cf and res_cf[0]["plaintext"] == "CTF{multi_key_rsa}"
