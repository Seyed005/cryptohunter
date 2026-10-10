import json

from app.cli import main


def test_cli_analyze_file(tmp_path, monkeypatch, capsys):
    file_path = tmp_path / "challenge.bin"
    file_path.write_bytes(b"CTF{hello_world}\x00")

    monkeypatch.setattr(
        "sys.argv",
        ["cryptohunter", "analyze-file", str(file_path)],
    )

    assert main() == 0

    output = capsys.readouterr().out
    assert "Strings found: 1" in output
    assert "CTF{hello_world}" in output


def test_cli_json_output(tmp_path, monkeypatch, capsys):
    file_path = tmp_path / "challenge.bin"
    file_path.write_bytes(b"CTF{json_test}\x00")

    monkeypatch.setattr(
        "sys.argv",
        [
            "cryptohunter",
            "analyze-file",
            str(file_path),
            "--json",
        ],
    )

    assert main() == 0

    result = json.loads(capsys.readouterr().out)
    assert "CTF{json_test}" in result["flags_found"]


def test_cli_missing_file(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(
        "sys.argv",
        [
            "cryptohunter",
            "analyze-file",
            str(tmp_path / "missing.bin"),
        ],
    )

    assert main() == 1
    assert "Error:" in capsys.readouterr().err
