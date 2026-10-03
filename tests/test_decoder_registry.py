import pytest

from app.analyzer.decoder_registry import decode_with


def test_decode_hex():
    assert decode_with("hex", "48656c6c6f") == "Hello"


def test_decode_base64():
    assert decode_with("base64", "SGVsbG8=") == "Hello"


def test_decode_base32():
    assert decode_with("base32", "JBSWY3DP") == "Hello"


def test_decode_binary():
    assert decode_with(
        "binary",
        "01001000 01100101 01101100 01101100 01101111",
    ) == "Hello"


def test_decode_octal():
    assert decode_with(
        "octal",
        "110 145 154 154 157",
    ) == "Hello"


def test_decode_ascii():
    assert decode_with(
        "ascii",
        "72 101 108 108 111",
    ) == "Hello"


def test_decode_decimal():
    assert decode_with(
        "decimal",
        "72 101 108 108 111",
    ) == "Hello"


def test_decode_morse():
    assert decode_with(
        "morse",
        ".... . .-.. .-.. ---",
    ) == "HELLO"


def test_decode_url():
    assert decode_with(
        "url",
        "Hello%20World",
    ) == "Hello World"


def test_unknown_decoder():
    with pytest.raises(ValueError):
        decode_with("unknown", "Hello")


def test_empty_input():
    with pytest.raises(ValueError):
        decode_with("hex", "")
