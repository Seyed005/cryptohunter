import pytest

from app.decoders.base32_decoder import is_base32, decode_base32


def test_valid_base32():
    assert is_base32("JBSWY3DPEBLW64TMMQ======") is True


def test_invalid_base32():
    assert is_base32("THIS_IS_NOT_BASE32!!!") is False


def test_empty_input():
    assert is_base32("") is False


def test_decode_base32():
    result = decode_base32("JBSWY3DPEBLW64TMMQ======")
    assert result == "Hello World"


def test_invalid_decode():
    with pytest.raises(ValueError):
        decode_base32("THIS_IS_NOT_BASE32!!!")


def test_incorrect_padding():
    with pytest.raises(ValueError):
        decode_base32("JBSWY3DPEBLW64TMMQ====")

