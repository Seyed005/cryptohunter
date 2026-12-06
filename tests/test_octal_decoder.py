import pytest

from app.decoders.octal_decoder import is_octal, decode_octal


def test_valid_octal():
    assert is_octal("110")
    assert is_octal("110 145 154 154 157")


def test_invalid_octal():
    assert not is_octal("128")
    assert not is_octal("999")
    assert not is_octal("THIS_IS_NOT_OCTAL")


def test_empty_input():
    assert not is_octal("")


def test_incomplete_octal():
    assert not is_octal("10")
    assert not is_octal("110 14")


def test_decode_octal():
    assert decode_octal("110") == "H"
    assert decode_octal("110 145 154 154 157") == "Hello"


def test_decode_ctf_text():
    encoded = "103 124 106 173 157 143 164 141 154 175"
    assert decode_octal(encoded) == "CTF{octal}"


def test_decode_mixed_two_and_three_digit_space_separated_octal():
    encoded = "103 124 106 173 61 62 63 175"
    assert decode_octal(encoded) == "CTF{123}"


def test_invalid_decode():
    with pytest.raises(ValueError):
        decode_octal("128")


def test_empty_decode():
    with pytest.raises(ValueError):
        decode_octal("")
