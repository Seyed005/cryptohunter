from app.detector.url_detector import detect_url


def test_detect_valid_url_encoding():
    assert detect_url("Hello%20World") is True


def test_detect_ctf_url_encoding():
    assert detect_url("CTF%7Bhello%7D") is True


def test_detect_normal_text():
    assert detect_url("Hello") is False


def test_detect_incomplete_percent_encoding():
    assert detect_url("100%") is False


def test_detect_malformed_percent_encoding():
    assert detect_url("Hello%ZZWorld") is False


def test_detect_empty_input():
    assert detect_url("") is False
