import pytest

from app.core import multi_path_solver
from app.core.multi_path_solver import solve_paths


def test_finds_flag_through_hex():
    paths = solve_paths("4354467b68656c6c6f7d")

    assert any(
        "CTF{hello}" in path["flags"]
        for path in paths
    )


def test_explores_alternative_candidate(monkeypatch):
    def fake_analyze(value):
        if value == "start":
            return [
                {
                    "encoding": "first",
                    "input": value,
                    "output": "dead_end",
                    "score": 99,
                },
                {
                    "encoding": "second",
                    "input": value,
                    "output": "CTF{found}",
                    "score": 50,
                },
            ]
        return []

    monkeypatch.setattr(
        multi_path_solver,
        "analyze",
        fake_analyze,
    )

    paths = solve_paths("start", top_k=2)

    assert any(
        "CTF{found}" in path["flags"]
        for path in paths
    )


def test_respects_top_k(monkeypatch):
    def fake_analyze(value):
        return [
            {
                "encoding": "first",
                "input": value,
                "output": "ordinary text",
                "score": 99,
            },
            {
                "encoding": "second",
                "input": value,
                "output": "CTF{hidden}",
                "score": 50,
            },
        ]

    monkeypatch.setattr(
        multi_path_solver,
        "analyze",
        fake_analyze,
    )

    paths = solve_paths("start", top_k=1)

    assert not any(
        "CTF{hidden}" in path["flags"]
        for path in paths
    )


def test_rejects_invalid_limits():
    with pytest.raises(ValueError):
        solve_paths("test", max_depth=-1)

    with pytest.raises(ValueError):
        solve_paths("test", top_k=0)

    with pytest.raises(ValueError):
        solve_paths("test", max_nodes=0)


def test_rejects_empty_input():
    with pytest.raises(ValueError):
        solve_paths("")
