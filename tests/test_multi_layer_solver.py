import pytest

from app.core.multi_layer_solver import solve_layers


def test_empty_input():
    with pytest.raises(ValueError):
        solve_layers("")


def test_single_layer():
    result = solve_layers("48656c6c6f")

    assert len(result) >= 1
    assert result[0]["encoding"] == "hex"
    assert result[0]["output"] == "Hello"


def test_hex_then_base64():
    result = solve_layers("534756736247383d")

    assert result[0]["encoding"] == "hex"
    assert result[0]["output"] == "SGVsbG8="

    assert result[1]["encoding"] == "base64"
    assert result[1]["output"] == "Hello"


def test_binary_single_layer():
    result = solve_layers("01001000")

    assert result[0]["encoding"] == "binary"
    assert result[0]["output"] == "H"


def test_max_depth():
    result = solve_layers(
        "534756736247383d",
        max_depth=1,
    )

    assert len(result) == 1


def test_history_contains_depth():
    result = solve_layers("48656c6c6f")

    assert result[0]["depth"] == 0

def test_flag_detected_after_decoding():
    result = solve_layers("4354467b68656c6c6f7d")

    assert result[0]["encoding"] == "hex"
    assert result[0]["output"] == "CTF{hello}"
    assert result[0]["flags"] == ["CTF{hello}"]


def test_flag_stops_solver():
    result = solve_layers("4354467b68656c6c6f7d")

    assert len(result) == 1


def test_no_flag_has_empty_flag_list():
    result = solve_layers("48656c6c6f")

    assert result[0]["flags"] == []
