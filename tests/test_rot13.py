import pytest

from app.ciphers.rot13 import rot13


def test_rot13_encode():
    assert rot13("Hello") == "Uryyb"


def test_rot13_decode():
    assert rot13("Uryyb") == "Hello"


def test_rot13_ctf_text():
    assert rot13("CTF{hello}") == "PGS{uryyb}"


def test_rot13_preserves_non_letters():
    assert rot13("Hello, CTF123!") == "Uryyb, PGS123!"


def test_rot13_is_symmetric():
    original = "CryptoHunter"
    assert rot13(rot13(original)) == original


def test_rot13_empty_input():
    with pytest.raises(ValueError):
        rot13("")
