from app.detector.base32_detector import detect_base32


def test_detect_valid_base32():
    assert detect_base32("JBSWY3DPEBLW64TMMQ======") is True


def test_detect_invalid_base32():
    assert detect_base32("THIS_IS_NOT_BASE32!!!") is False


def test_detect_empty_input():
    assert detect_base32("") is False


def test_detect_hex_as_base32():
    assert detect_base32("48656c6c6f") is False


def test_detect_plain_word_not_base32():
    assert detect_base32("password") is False
