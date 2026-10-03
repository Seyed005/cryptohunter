from app.analyzer.detector_registry import detect_encodings


def test_detect_hex():
    assert "hex" in detect_encodings("48656c6c6f")


def test_detect_base64():
    assert "base64" in detect_encodings("SGVsbG8=")


def test_detect_binary():
    assert "binary" in detect_encodings("01001000")


def test_detect_octal():
    assert "octal" in detect_encodings("110 145 154 154 157")


def test_detect_ascii():
    assert "ascii" in detect_encodings("72 101 108 108 111")


def test_detect_decimal():
    assert "decimal" in detect_encodings("72 101 108 108 111")


def test_detect_morse():
    assert "morse" in detect_encodings(".... . .-.. .-.. ---")


def test_detect_url():
    assert "url" in detect_encodings("Hello%20World")


def test_detect_empty_input():
    assert detect_encodings("") == []


def test_detect_plain_text():
    assert detect_encodings("Hello World") == []
