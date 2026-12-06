import hashlib
import random

from cryptography.hazmat.primitives import padding as sym_padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from sympy import nextprime

from app.attacks.dlog_attacks import bsgs, pohlig_hellman
from app.attacks.hash_attacks import crack_hash, identify_hash
from app.attacks.prng_attacks import (
    predict_lcg_next,
    predict_mt19937,
    recover_lcg_params,
)
from app.attacks.symmetric_attacks import (
    break_many_time_pad,
    decrypt_aes,
    detect_ecb_repeats,
)


def test_lcg_parameter_recovery_and_prediction():
    m = 2147483647
    a = 48271
    c = 12345
    state = 987654321
    outputs = []
    for _ in range(8):
        state = (a * state + c) % m
        outputs.append(state)

    recovered = recover_lcg_params(outputs[:6])
    assert recovered == {"m": m, "a": a, "c": c}
    assert predict_lcg_next(outputs[5], recovered["a"], recovered["c"], recovered["m"], 2) == outputs[6:8]


def test_mt19937_state_cloning():
    rng = random.Random(1337)
    outputs = [rng.getrandbits(32) for _ in range(628)]
    predicted = predict_mt19937(outputs[:624], count=4)
    assert predicted == outputs[624:628]


def test_dlog_bsgs_and_pohlig_hellman():
    p = int(nextprime(1_000_000))
    g = 5
    x_secret = 412345
    h = pow(g, x_secret, p)
    assert bsgs(g, h, p) == x_secret

    # Smooth prime (p - 1 = 2 * 3^2 * 5 * 7 * 11 * 13 * 17 * 19 * 23 * 29 * 31 + ...)
    smooth_base = 2 * 9 * 5 * 7 * 11 * 13 * 17 * 19 * 23 * 29
    k = 1
    while True:
        cand = smooth_base * k + 1
        if cand == int(nextprime(cand - 1)) and all(f < 1 << 20 for f in [k]):
            p_smooth = cand
            break
        k += 1
    g2 = 2
    secret = 123456789 % (p_smooth - 1)
    h2 = pow(g2, secret, p_smooth)
    assert pow(g2, pohlig_hellman(g2, h2, p_smooth), p_smooth) == h2


def test_symmetric_ecb_cbc_and_many_time_pad():
    key = b"0123456789abcdef"
    iv = b"fedcba9876543210"
    padder = sym_padding.PKCS7(128).padder()
    pt = b"A" * 32 + b"CTF{aes_ok}"
    padded = padder.update(pt) + padder.finalize()

    ecb_ct = Cipher(algorithms.AES(key), modes.ECB()).encryptor().update(padded)
    assert detect_ecb_repeats(ecb_ct)["is_ecb_likely"] is True
    assert decrypt_aes(ecb_ct, key, mode="ECB") == pt

    cbc_ct = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor().update(padded)
    assert decrypt_aes(cbc_ct, key, mode="CBC", iv=iv) == pt

    # Many-Time Pad
    stream_key = b"super_secret_reused_keystream_for_ctf!"
    messages = [
        b"the quick brown fox jumps over ",
        b"hello world this is a test msg ",
        b"another english sentence here  ",
        b"we are testing reused keystream",
        b"cryptography challenges are fun",
        b"please recover all the spaces  ",
        b"secret messages in stream mode ",
        b"never reuse a one time pad key ",
        b"CTF{many_time_pad_broken_now}  ",
    ]
    cts = [bytes(m[i] ^ stream_key[i] for i in range(len(m))) for m in messages]
    mtp = break_many_time_pad(cts, crib=b"CTF{")
    assert "CTF{many_time_pad_broken_now}" in mtp["flags"]


def test_hash_identify_and_crack():
    md5_hash = hashlib.md5(b"cryptohunter").hexdigest()
    assert "MD5" in identify_hash(md5_hash)
    res = crack_hash(md5_hash)
    assert res["cracked"] is True
    assert res["plaintext"] == "cryptohunter"

    sha256_hash = hashlib.sha256(b"my_custom_word").hexdigest()
    assert "SHA256" in identify_hash(sha256_hash)
    res2 = crack_hash(sha256_hash, wordlist=["nope", "my_custom_word"])
    assert res2["cracked"] is True
    assert res2["plaintext"] == "my_custom_word"
