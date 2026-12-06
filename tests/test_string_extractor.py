import pytest

from app.extractors.string_extractor import extract_strings


def test_extract_printable_strings(tmp_path):
    file_path = tmp_path / "sample.bin"
    file_path.write_bytes(
        b"Hello\x00World\x00"
    )

    assert extract_strings(str(file_path)) == [
        "Hello",
        "World",
    ]


def test_extract_encoded_candidates(tmp_path):
    file_path = tmp_path / "challenge.txt"
    file_path.write_text(
        "48656c6c6f\nSGVsbG8=\n",
        encoding="utf-8",
    )

    assert extract_strings(str(file_path)) == [
        "48656c6c6f",
        "SGVsbG8=",
    ]


def test_minimum_length(tmp_path):
    file_path = tmp_path / "sample.txt"
    file_path.write_bytes(b"ABC\x00HELLO")

    assert extract_strings(
        str(file_path),
        min_length=4,
    ) == ["HELLO"]


def test_empty_path():
    with pytest.raises(ValueError):
        extract_strings("")


def test_missing_file(tmp_path):
    with pytest.raises(FileNotFoundError):
        extract_strings(str(tmp_path / "missing.txt"))


def test_invalid_minimum_length(tmp_path):
    file_path = tmp_path / "sample.txt"
    file_path.write_text("Hello", encoding="utf-8")

    with pytest.raises(ValueError):
        extract_strings(str(file_path), min_length=0)


def test_directory_path(tmp_path):
    with pytest.raises(ValueError):
        extract_strings(str(tmp_path))


def test_ignores_high_binary_bytes(tmp_path):
    file_path = tmp_path / "binary.bin"
    file_path.write_bytes(b"\xa1\xa2\xa3\xa4\xa5\x00CTF{clean}")
    assert extract_strings(str(file_path)) == ["CTF{clean}"]
