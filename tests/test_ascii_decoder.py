import pytest

from app.decoders.ascii_decoder import is_ascii, decode_ascii


def test_valid_ascii():
    assert is_ascii("72")
    assert is_ascii("72 101 108 108 111")


def test_invalid_ascii():
    assert not is_ascii("128")
    assert not is_ascii("Hello")
    assert not is_ascii("THIS_IS_NOT_ASCII")


def test_empty_input():
    assert not is_ascii("")


def test_decode_ascii():
    assert decode_ascii("72") == "H"
    assert decode_ascii("72 101 108 108 111") == "Hello"


def test_decode_ctf_text():
    encoded = "67 84 70 123 97 115 99 105 105 125"
    assert decode_ascii(encoded) == "CTF{ascii}"


def test_invalid_decode():
    with pytest.raises(ValueError):
        decode_ascii("128")


def test_empty_decode():
    with pytest.raises(ValueError):
        decode_ascii("")
