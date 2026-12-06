import base64

import base58

from app.analyzer.analyzer import analyze
from app.analyzer.decoder_registry import decode_with
from app.analyzer.detector_registry import detect_encodings
from app.ciphers.rail_fence import break_rail_fence, rail_fence_decrypt
from app.ciphers.rot47 import rot47
from app.ciphers.vigenere import break_vigenere, vigenere_decrypt, vigenere_encrypt


def test_base58_detect_and_decode():
    encoded = base58.b58encode(b"CTF{base58_ok}").decode("ascii")
    assert "base58" in detect_encodings(encoded)
    assert decode_with("base58", encoded) == "CTF{base58_ok}"
    results = analyze(encoded)
    assert results[0]["output"] == "CTF{base58_ok}"


def test_base85_and_ascii85_detect_and_decode():
    b85 = base64.b85encode(b"CTF{base85_ok}").decode("ascii")
    a85 = base64.a85encode(b"CTF{ascii85_ok}", adobe=True).decode("ascii")

    assert "base85" in detect_encodings(b85)
    assert decode_with("base85", b85) == "CTF{base85_ok}"
    assert "base85" in detect_encodings(a85)
    assert decode_with("base85", a85) == "CTF{ascii85_ok}"


def test_rot47_roundtrip_and_analyze():
    enc = rot47("CTF{rot47_test}")
    assert enc != "CTF{rot47_test}"
    assert rot47(enc) == "CTF{rot47_test}"
    results = analyze(enc)
    assert any(r["encoding"] == "rot47" and r["output"] == "CTF{rot47_test}" for r in results)


def test_vigenere_roundtrip_and_auto_break():
    plaintext = (
        "This secret CTF{vigenere_cracked} message uses a repeating key in plain English "
        "text so index of coincidence and frequency analysis can recover it cleanly."
    )
    ciphertext = vigenere_encrypt(plaintext, "CRYPTO")
    assert vigenere_decrypt(ciphertext, "CRYPTO") == plaintext

    hits = break_vigenere(ciphertext, top_n=1)
    assert hits
    assert hits[0]["output"] == plaintext
    assert any(r["output"] == plaintext for r in analyze(ciphertext))


def test_rail_fence_decrypt_and_auto_break():
    # "CTF{rail_fence_flag}" encrypted with 3 rails
    plaintext = "CTF{rail_fence_flag}"
    rails = 3
    rows = [""] * rails
    r, d = 0, 1
    for ch in plaintext:
        rows[r] += ch
        if r == 0:
            d = 1
        elif r == rails - 1:
            d = -1
        r += d
    ciphertext = "".join(rows)

    assert rail_fence_decrypt(ciphertext, 3) == plaintext
    hits = break_rail_fence(ciphertext, top_n=1)
    assert hits and hits[0]["output"] == plaintext
    assert any(res["output"] == plaintext for res in analyze(ciphertext))
