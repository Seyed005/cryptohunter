from app.detector.decimal_detector import detect_decimal


def test_detect_valid_decimal():
    assert detect_decimal("72")
    assert detect_decimal("72 101 108 108 111")


def test_detect_ctf_decimal():
    assert detect_decimal(
        "67 84 70 123 100 101 99 105 109 97 108 125"
    )


def test_detect_byte_boundaries():
    assert detect_decimal("0")
    assert detect_decimal("127")
    assert detect_decimal("255")


def test_detect_invalid_decimal():
    assert not detect_decimal("256")
    assert not detect_decimal("-1")
    assert not detect_decimal("Hello")
    assert not detect_decimal("THIS_IS_NOT_DECIMAL")


def test_detect_empty_input():
    assert not detect_decimal("")


def test_detect_hex_as_decimal():
    assert not detect_decimal("48656c6c6f")
