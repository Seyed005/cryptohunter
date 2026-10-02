import pytest

from app.decoders.hex_decoder import is_hex, decode_hex


def test_valid_hex():
    assert is_hex("48656c6c6f") is True


def test_invalid_hex():
    assert is_hex("48656cZZ") is False


def test_odd_length_hex():
    assert is_hex("48656c6") is False


def test_empty_input():
    assert is_hex("") is False


def test_decode_hex():
    assert decode_hex("48656c6c6f") == "Hello"


def test_decode_ctf_text():
    result = decode_hex("48656c6c6f204354467b6865787d")
    assert result == "Hello CTF{hex}"


def test_invalid_decode():
    with pytest.raises(ValueError):
        decode_hex("48656cZZ")
