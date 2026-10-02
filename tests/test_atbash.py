import pytest

from app.ciphers.atbash import atbash


def test_atbash():
    assert atbash("Hello") == "Svool"


def test_atbash_reverse():
    assert atbash("Svool") == "Hello"


def test_atbash_uppercase():
    assert atbash("ABCDEFGHIJKLMNOPQRSTUVWXYZ") == "ZYXWVUTSRQPONMLKJIHGFEDCBA"


def test_atbash_lowercase():
    assert atbash("abcdefghijklmnopqrstuvwxyz") == "zyxwvutsrqponmlkjihgfedcba"


def test_atbash_ctf():
    assert atbash("CTF{hello123}") == "XGU{svool123}"


def test_atbash_preserves_non_letters():
    assert atbash("Hello, World! 123") == "Svool, Dliow! 123"


def test_atbash_is_reversible():
    text = "CryptoHunter"
    assert atbash(atbash(text)) == text


def test_atbash_empty():
    with pytest.raises(ValueError):
        atbash("")
