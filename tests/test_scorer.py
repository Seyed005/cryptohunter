from app.analyzer.scorer import score_output


def test_empty_output():
    assert score_output("") == 0.0


def test_printable_text_scores_higher():
    assert score_output("Hello World") > score_output("\x01\x02\x03")


def test_flag_gets_bonus():
    assert score_output("CTF{hello}") > score_output("hello")


def test_flag_detection_is_case_insensitive():
    assert score_output("ctf{hello}") > score_output("hello")


def test_normal_text_has_positive_score():
    assert score_output("Hello") > 0


def test_non_printable_output_is_penalized():
    assert score_output("\x01\x02\x03") < score_output("ABC")
