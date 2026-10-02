import pytest

from app.decoders.url_decoder import decode_url


def test_decode_url():
    assert decode_url("Hello%20World") == "Hello World"


def test_decode_ctf_flag():
    assert decode_url("CTF%7Bhello%7D") == "CTF{hello}"


def test_decode_ctf_text():
    assert decode_url("Hello%20CTF%7Bhello%7D") == "Hello CTF{hello}"


def test_normal_text():
    assert decode_url("Hello") == "Hello"


def test_special_characters():
    assert decode_url("%2F%3F%26%3D") == "/?&="


def test_empty_input():
    with pytest.raises(ValueError):
        decode_url("")

