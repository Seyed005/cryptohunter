import pytest

from app.core.pipeline import apply_pipeline


def test_single_transformation():
    result, history = apply_pipeline(
        "hello",
        [("upper", str.upper)],
    )

    assert result == "HELLO"
    assert history == ["hello", "HELLO"]


def test_multiple_transformations():
    result, history = apply_pipeline(
        "hello",
        [
            ("upper", str.upper),
            ("lower", str.lower),
        ],
    )

    assert result == "hello"
    assert history == ["hello", "HELLO", "hello"]


def test_pipeline_preserves_order():
    result, history = apply_pipeline(
        "hello",
        [
            ("add", lambda value: value + " world"),
            ("upper", str.upper),
        ],
    )

    assert result == "HELLO WORLD"
    assert history == ["hello", "hello world", "HELLO WORLD"]


def test_empty_input():
    with pytest.raises(ValueError):
        apply_pipeline("", [])


def test_empty_pipeline():
    result, history = apply_pipeline("hello", [])

    assert result == "hello"
    assert history == ["hello"]
