from app.flagfinder.flag_finder import contains_flag, find_flags


def test_ctf_flag():
    assert find_flags("CTF{hello}") == ["CTF{hello}"]


def test_flag():
    assert find_flags("FLAG{secret}") == ["FLAG{secret}"]


def test_htb_flag():
    assert find_flags("HTB{root}") == ["HTB{root}"]


def test_thm_flag():
    assert find_flags("THM{room}") == ["THM{room}"]


def test_text_without_flag():
    assert find_flags("Hello World") == []


def test_contains_flag():
    assert contains_flag("something CTF{hello} here") is True


def test_no_flag():
    assert contains_flag("nothing here") is False


def test_multiple_flags():
    result = find_flags(
        "CTF{one} and FLAG{two} and HTB{three}"
    )

    assert result == [
        "CTF{one}",
        "FLAG{two}",
        "HTB{three}",
    ]


def test_empty_input():
    assert find_flags("") == []
    assert contains_flag("") is False


def test_prefixed_ctf_flag_not_truncated():
    assert find_flags("picoCTF{full_flag}") == ["picoCTF{full_flag}"]


def test_custom_flag_format():
    assert find_flags("here is DUCTF{custom_prefix}", flag_format="DUCTF") == [
        "DUCTF{custom_prefix}"
    ]
