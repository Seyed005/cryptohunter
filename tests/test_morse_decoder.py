import pytest

from app.decoders.morse_decoder import decode_morse


def test_decode_morse():
    assert decode_morse(".... . .-.. .-.. ---") == "HELLO"


def test_decode_morse_words():
    assert decode_morse("-.-. - ..-. / .... . .-.. .-.. ---") == "CTF HELLO"


def test_decode_morse_world():
    assert decode_morse(".-- --- .-. .-.. -..") == "WORLD"


def test_decode_morse_numbers():
    assert decode_morse(".... .---- ..--- ...--") == "H123"


def test_decode_morse_ctf():
    assert decode_morse("-.-. - ..-.") == "CTF"


def test_decode_morse_punctuation():
    assert decode_morse(".... . .-.. .-.. --- --..--") == "HELLO,"


def test_decode_morse_preserves_word_spacing():
    assert decode_morse(".... .. / - .... . .-. .") == "HI THERE"


def test_decode_morse_slash_without_spaces():
    assert decode_morse(".... ../ - .... . .-. .") == "HI THERE"
    assert decode_morse(".... ../.-..") == "HI L"


def test_empty_input():
    with pytest.raises(ValueError):
        decode_morse("")


def test_invalid_morse():
    with pytest.raises(ValueError):
        decode_morse(".... .... ???")


def test_non_string_input():
    with pytest.raises(TypeError):
        decode_morse(None)
