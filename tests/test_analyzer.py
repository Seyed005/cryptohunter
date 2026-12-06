from app.analyzer.analyzer import analyze


def test_analyze_hex():
    results = analyze("48656c6c6f")

    assert any(
        result["encoding"] == "hex"
        and result["output"] == "Hello"
        for result in results
    )


def test_analyze_base64():
    results = analyze("SGVsbG8=")

    assert any(
        result["encoding"] == "base64"
        and result["output"] == "Hello"
        for result in results
    )


def test_analyze_binary():
    results = analyze("01001000")

    assert any(
        result["encoding"] == "binary"
        and result["output"] == "H"
        for result in results
    )


def test_analyze_morse():
    results = analyze(".... . .-.. .-.. ---")

    assert any(
        result["encoding"] == "morse"
        and result["output"] == "HELLO"
        for result in results
    )


def test_analyze_url():
    results = analyze("Hello%20World")

    assert any(
        result["encoding"] == "url"
        and result["output"] == "Hello World"
        for result in results
    )


def test_analyze_empty():
    try:
        analyze("")
        assert False
    except ValueError:
        assert True
def test_analyze_includes_score():
    results = analyze("48656c6c6f")

    hex_result = next(
        result for result in results
        if result["encoding"] == "hex"
    )

    assert "score" in hex_result
    assert hex_result["score"] > 0


def test_analyze_results_are_sorted_by_score():
    results = analyze("01001000")

    scores = [result["score"] for result in results]

    assert scores == sorted(scores, reverse=True)


def test_analyze_rot13_flag():
    results = analyze("PGS{uryyb}")
    assert results[0]["encoding"] == "rot13"
    assert results[0]["output"] == "CTF{hello}"


def test_analyze_caesar_flag():
    results = analyze("FWI{khoor}")
    assert results[0]["encoding"].startswith("caesar:")
    assert results[0]["output"] == "CTF{hello}"


def test_analyze_atbash_flag():
    results = analyze("XGU{svool}")
    assert results[0]["encoding"] == "atbash"
    assert results[0]["output"] == "CTF{hello}"


def test_analyze_single_byte_xor_hex_flag():
    # "CTF{hello}" XOR 0x53 -> hex
    xored_hex = bytes(b ^ 0x53 for b in b"CTF{hello}").hex()
    results = analyze(xored_hex)
    assert results[0]["encoding"] == "xor_hex:0x53"
    assert results[0]["output"] == "CTF{hello}"
