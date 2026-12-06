import pytest

from app.ciphers.xor import (
    break_repeating_key_xor,
    break_single_byte_xor,
    xor_bytes,
)


def test_xor_bytes_roundtrip():
    plaintext = b"CTF{xor_roundtrip}"
    key = b"KEY"
    encrypted = xor_bytes(plaintext, key)
    assert encrypted != plaintext
    assert xor_bytes(encrypted, key) == plaintext


def test_xor_bytes_rejects_empty():
    with pytest.raises(ValueError):
        xor_bytes(b"", b"K")
    with pytest.raises(ValueError):
        xor_bytes(b"hello", b"")


def test_break_single_byte_xor_finds_flag():
    plaintext = b"CTF{single_byte_xor}"
    encrypted = xor_bytes(plaintext, b"\x53")
    hits = break_single_byte_xor(encrypted, top_n=1)
    assert hits
    assert hits[0]["key"] == 0x53
    assert hits[0]["output"] == "CTF{single_byte_xor}"


def test_break_repeating_key_xor_finds_flag():
    plaintext = b"This is a secret message containing CTF{repeating_xor_key} inside."
    encrypted = xor_bytes(plaintext, b"ICE")
    hits = break_repeating_key_xor(encrypted, top_n=1)
    assert hits
    assert hits[0]["output"] == plaintext.decode("utf-8")
    assert hits[0]["key"] == b"ICE"
