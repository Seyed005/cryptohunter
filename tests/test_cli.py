import io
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


def test_cli_solve_direct_string(monkeypatch, capsys):
    # hex(rot13("CTF{cli_solve}"))
    payload = "PGS{pyv_fbyir}".encode("ascii").hex()
    monkeypatch.setattr(
        "sys.argv",
        ["cryptohunter", "solve", payload, "--json"],
    )

    assert main() == 0
    result = json.loads(capsys.readouterr().out)
    assert "CTF{cli_solve}" in result["flags"]


def test_cli_solve_stdin_with_flag_format(monkeypatch, capsys):
    import base64

    payload = base64.b64encode(b"DUCTF{stdin_flag}").decode("ascii")
    monkeypatch.setattr("sys.stdin", io.StringIO(payload + "\n"))
    monkeypatch.setattr(
        "sys.argv",
        ["cryptohunter", "solve", "--stdin", "--flag-format", "DUCTF"],
    )

    assert main() == 0
    output = capsys.readouterr().out
    assert "DUCTF{stdin_flag}" in output


def test_cli_solve_empty_returns_error(monkeypatch, capsys):
    monkeypatch.setattr(
        "sys.argv",
        ["cryptohunter", "solve"],
    )

    assert main() == 1
    assert "Error:" in capsys.readouterr().err
