from app.detector.octal_detector import detect_octal


def test_detect_valid_octal():
    assert detect_octal("110")
    assert detect_octal("110 145 154 154 157")


def test_detect_ctf_octal():
    assert detect_octal(
        "103 124 106 173 157 143 164 141 154 175"
    )


def test_detect_invalid_octal():
    assert not detect_octal("128")
    assert not detect_octal("999")
    assert not detect_octal("THIS_IS_NOT_OCTAL")


def test_detect_empty_input():
    assert not detect_octal("")


def test_detect_incomplete_octal():
    assert not detect_octal("10")
    assert not detect_octal("110 14")


def test_detect_hex_as_octal():
    assert not detect_octal("48656c6c6f")


def test_detect_plain_text_as_octal():
    assert not detect_octal("Hello")
