from app.detector.hex_detector import detect_hex


def test_detect_valid_hex():
    assert detect_hex("48656c6c6f") is True


def test_detect_invalid_hex():
    assert detect_hex("48656cZZ") is False


def test_detect_odd_length_hex():
    assert detect_hex("48656c6") is False


def test_detect_empty_input():
    assert detect_hex("") is False
