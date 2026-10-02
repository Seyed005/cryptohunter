import pytest

from app.decoders.binary_decoder import is_binary, decode_binary


def test_valid_binary():
    assert is_binary("01001000")
    assert is_binary("01001000 01100101 01101100 01101100 01101111")


def test_invalid_binary():
    assert not is_binary("01010102")
    assert not is_binary("THIS_IS_NOT_BINARY")


def test_empty_input():
    assert not is_binary("")


def test_odd_length_binary():
    assert not is_binary("101")


def test_decode_binary():
    assert decode_binary("01001000") == "H"
    assert decode_binary(
        "01001000 01100101 01101100 01101100 01101111"
    ) == "Hello"


def test_decode_ctf_text():
    encoded = (
        "01000011 01010100 01000110 01111011 "
        "01100010 01101001 01101110 01100001 "
        "01110010 01111001 01111101"
    )

    assert decode_binary(encoded) == "CTF{binary}"


def test_invalid_decode():
    with pytest.raises(ValueError):
        decode_binary("01010102")


def test_empty_decode():
    with pytest.raises(ValueError):
        decode_binary("")
