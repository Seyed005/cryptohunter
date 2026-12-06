import pytest

from app.core.file_analyzer import analyze_file


def test_analyze_file_finds_plain_flag(tmp_path):
    file_path = tmp_path / "challenge.bin"
    file_path.write_bytes(
        b"random\x00CTF{hello_world}\x00"
    )

    result = analyze_file(str(file_path))

    assert result["strings_found"] == 2
    assert "CTF{hello_world}" in result["flags_found"]


def test_analyze_file_finds_hex_encoded_flag(tmp_path):
    file_path = tmp_path / "encoded.bin"

    # Hex encoding of CTF{hello}
    file_path.write_bytes(
        b"4354467b68656c6c6f7d"
    )

    result = analyze_file(str(file_path))

    assert "CTF{hello}" in result["flags_found"]


def test_analyze_file_returns_source_strings(tmp_path):
    file_path = tmp_path / "sample.txt"
    file_path.write_text(
        "SGVsbG8=\n",
        encoding="utf-8",
    )

    result = analyze_file(str(file_path))

    assert result["strings_found"] == 1
    assert result["results"][0]["source"] == "SGVsbG8="


def test_analyze_file_missing_file(tmp_path):
    with pytest.raises(FileNotFoundError):
        analyze_file(str(tmp_path / "missing.bin"))


def test_analyze_file_empty_binary(tmp_path):
    file_path = tmp_path / "empty.bin"
    file_path.write_bytes(b"\x00\x01\x02")

    result = analyze_file(str(file_path))

    assert result["strings_found"] == 0
    assert result["flags_found"] == []
    assert result["results"] == []


def test_analyze_file_invalid_min_length(tmp_path):
    file_path = tmp_path / "sample.txt"
    file_path.write_text("Hello", encoding="utf-8")

    with pytest.raises(ValueError):
        analyze_file(str(file_path), min_length=0)


def test_analyze_file_solves_hex_base64_rot13_chain(tmp_path):
    import base64
    from app.ciphers.rot13 import rot13

    # CTF{layered} -> rot13 -> base64 -> hex
    rot_flag = rot13("CTF{layered}").encode("ascii")
    payload = base64.b64encode(rot_flag).decode("ascii").encode("ascii").hex()
    file_path = tmp_path / "chain.txt"
    file_path.write_text(payload, encoding="utf-8")

    result = analyze_file(str(file_path))
    assert "CTF{layered}" in result["flags_found"]


def test_analyze_file_custom_flag_format(tmp_path):
    import base64

    payload = base64.b64encode(b"DUCTF{custom_format}").decode("ascii")
    file_path = tmp_path / "custom.txt"
    file_path.write_text(payload, encoding="utf-8")

    result = analyze_file(str(file_path), flag_format="DUCTF")
    assert "DUCTF{custom_format}" in result["flags_found"]
