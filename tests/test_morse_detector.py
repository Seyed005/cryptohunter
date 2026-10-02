from app.detector.morse_detector import detect_morse


def test_detect_valid_morse():
    assert detect_morse(".... . .-.. .-.. ---") is True


def test_detect_morse_with_words():
    assert detect_morse("-.-. - ..-. / .... . .-.. .-.. ---") is True


def test_detect_invalid_morse():
    assert detect_morse("THIS IS NOT MORSE") is False


def test_detect_plain_text():
    assert detect_morse("Hello") is False


def test_detect_empty_input():
    assert detect_morse("") is False


def test_detect_hex_as_morse():
    assert detect_morse("48656c6c6f") is False


def test_detect_invalid_symbols():
    assert detect_morse(".... .... ???") is False


def test_detect_morse_numbers():
    assert detect_morse(".... .---- ..--- ...--") is True


def test_detect_morse_punctuation():
    assert detect_morse(".... . .-.. .-.. --- --..--") is True


def test_detect_non_string():
    assert detect_morse(None) is False

