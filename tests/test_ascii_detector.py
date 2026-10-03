from app.detector.ascii_detector import detect_ascii


def test_detect_valid_ascii():
    assert detect_ascii("72")
    assert detect_ascii("72 101 108 108 111")


def test_detect_ctf_ascii():
    assert detect_ascii(
        "67 84 70 123 97 115 99 105 105 125"
    )


def test_detect_invalid_ascii():
    assert not detect_ascii("128")
    assert not detect_ascii("Hello")
    assert not detect_ascii("THIS_IS_NOT_ASCII")


def test_detect_empty_input():
    assert not detect_ascii("")


def test_detect_hex_as_ascii():
    assert not detect_ascii("48656c6c6f")


def test_detect_plain_text_as_ascii():
    assert not detect_ascii("Hello")
