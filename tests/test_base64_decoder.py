import pytest

from app.decoders.base64_decoder import is_base64, decode_base64


def test_valid_base64():
    assert is_base64("SGVsbG8=") is True


def test_invalid_base64():
    assert is_base64("THIS_IS_NOT_BASE64!!!") is False


def test_empty_input():
    assert is_base64("") is False


def test_decode_base64():
    result = decode_base64("SGVsbG8=")
    assert result == "Hello"


def test_decode_ctf_text():
    result = decode_base64("SGVsbG8gQ1RGe2hlbGxvfQ==")
    assert result == "Hello CTF{hello}"


def test_invalid_decode():
    with pytest.raises(ValueError):
        decode_base64("THIS_IS_NOT_BASE64!!!")


def test_hex_not_base64():
    assert is_base64("48656c6c6f") is False
