import pytest

from app.decoders.decimal_decoder import is_decimal, decode_decimal


def test_valid_decimal():
    assert is_decimal("72")
    assert is_decimal("72 101 108 108 111")


def test_invalid_decimal():
    assert not is_decimal("256")
    assert not is_decimal("-1")
    assert not is_decimal("Hello")
    assert not is_decimal("THIS_IS_NOT_DECIMAL")


def test_empty_input():
    assert not is_decimal("")


def test_decode_decimal():
    assert decode_decimal("72") == "H"
    assert decode_decimal("72 101 108 108 111") == "Hello"


def test_decode_ctf_text():
    encoded = "67 84 70 123 100 101 99 105 109 97 108 125"
    assert decode_decimal(encoded) == "CTF{decimal}"


def test_decode_byte_boundaries():
    assert decode_decimal("0") == "\x00"
    assert decode_decimal("127") == "\x7f"
    assert decode_decimal("255") == "\xff"


def test_invalid_decode():
    with pytest.raises(ValueError):
        decode_decimal("256")


def test_empty_decode():
    with pytest.raises(ValueError):
        decode_decimal("")
