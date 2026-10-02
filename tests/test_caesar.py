import pytest

from app.ciphers.caesar import caesar


def test_caesar_positive_shift():
    assert caesar("Hello", 3) == "Khoor"


def test_caesar_negative_shift():
    assert caesar("Khoor", -3) == "Hello"


def test_caesar_uppercase_wrap():
    assert caesar("XYZ", 3) == "ABC"


def test_caesar_lowercase_wrap():
    assert caesar("xyz", 3) == "abc"


def test_caesar_ctf_text():
    assert caesar("CTF{hello123}", 3) == "FWI{khoor123}"


def test_caesar_preserves_symbols_and_numbers():
    assert caesar("Hello, World! 123", 3) == "Khoor, Zruog! 123"


def test_caesar_zero_shift():
    assert caesar("CryptoHunter", 0) == "CryptoHunter"


def test_caesar_large_shift():
    assert caesar("ABC", 26) == "ABC"


def test_caesar_empty_input():
    with pytest.raises(ValueError):
        caesar("", 3)


def test_caesar_invalid_shift_type():
    with pytest.raises(TypeError):
        caesar("Hello", "3")
