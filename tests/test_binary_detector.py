from app.detector.binary_detector import detect_binary


def test_detect_valid_binary():
    assert detect_binary("01001000")
    assert detect_binary(
        "01001000 01100101 01101100 01101100 01101111"
    )


def test_detect_ctf_binary():
    assert detect_binary(
        "01000011 01010100 01000110 01111011 "
        "01100010 01101001 01101110 01100001 "
        "01110010 01111001 01111101"
    )


def test_detect_invalid_binary():
    assert not detect_binary("01010102")
    assert not detect_binary("THIS_IS_NOT_BINARY")


def test_detect_empty_binary():
    assert not detect_binary("")


def test_detect_odd_length_binary():
    assert not detect_binary("101")


def test_detect_hex_as_binary():
    assert not detect_binary("48656c6c6f")


def test_detect_plain_text_as_binary():
    assert not detect_binary("Hello")
