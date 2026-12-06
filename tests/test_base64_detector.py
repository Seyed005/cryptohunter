from app.detector.base64_detector import detect_base64


def test_detect_valid_base64():
    assert detect_base64("SGVsbG8=") is True


def test_detect_ctf_base64():
    assert detect_base64("SGVsbG8gQ1RGe2hlbGxvfQ==") is True


def test_detect_invalid_base64():
    assert detect_base64("THIS_IS_NOT_BASE64!!!") is False


def test_detect_empty_input():
    assert detect_base64("") is False


def test_detect_hex_as_base64():
    assert detect_base64("48656c6c6f") is False


def test_detect_plain_text_as_base64():
    assert detect_base64("Hello") is False


def test_detect_null_bytes_not_base64():
    assert detect_base64("AAAA") is False
