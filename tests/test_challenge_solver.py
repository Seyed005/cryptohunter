import base64
import hashlib
import json

from cryptography.hazmat.primitives import padding as sym_padding, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from sympy import nextprime

from app.ciphers.rot13 import rot13
from app.cli import main
from app.core.challenge_solver import solve_challenge


def test_auto_solve_rsa_directory_with_nested_encoding(tmp_path):
    key = rsa.generate_private_key(public_exponent=3, key_size=1024)
    pub = key.public_key()
    n = pub.public_numbers().n
    pem = pub.public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("utf-8")

    inner = base64.b64encode(rot13("CTF{rsa_plus_layers}").encode("ascii"))
    m = int.from_bytes(inner, "big")
    c = pow(m, 3, n)

    (tmp_path / "pub.pem").write_text(pem, encoding="utf-8")
    (tmp_path / "output.txt").write_text(f"c = {c}\n", encoding="utf-8")

    result = solve_challenge(str(tmp_path))
    assert "rsa" in result["attacks_run"]
    assert "CTF{rsa_plus_layers}" in result["flags_found"]


def test_auto_solve_dh_pohlig_hellman_with_aes(tmp_path):
    smooth = 2 * 9 * 5 * 7 * 11 * 13 * 17 * 19 * 23 * 29
    k = 1
    while True:
        cand = smooth * k + 1
        if cand == int(nextprime(cand - 1)):
            p = cand
            break
        k += 1

    g = 2
    a = 1234567
    b = 7654321
    A = pow(g, a, p)
    B = pow(g, b, p)
    shared = pow(B, a, p)
    aes_key = hashlib.sha256(str(shared).encode()).digest()[:16]
    iv = b"1234567890abcdef"
    padder = sym_padding.PKCS7(128).padder()
    padded = padder.update(b"CTF{dh_pohlig_aes}") + padder.finalize()
    ct = Cipher(algorithms.AES(aes_key), modes.CBC(iv)).encryptor().update(padded)

    chall_py = tmp_path / "chall.py"
    chall_py.write_text(
        f"p = {p}\ng = {g}\nA = {A}\nB = {B}\niv = {iv.hex()!r}\nct = {ct.hex()!r}\n",
        encoding="utf-8",
    )

    result = solve_challenge(str(chall_py))
    assert "dlog" in result["attacks_run"]
    assert "CTF{dh_pohlig_aes}" in result["flags_found"]


def test_cli_auto_solve_rsa_and_hash(tmp_path, monkeypatch, capsys):
    # 1. auto-solve on LCG dump
    m, a, c = 2147483647, 48271, 999
    s = 42
    outs = []
    for _ in range(7):
        s = (a * s + c) % m
        outs.append(s)
    lcg_file = tmp_path / "lcg.txt"
    lcg_file.write_text(f"outputs = {outs[:6]}\n", encoding="utf-8")

    monkeypatch.setattr("sys.argv", ["cryptohunter", "auto-solve", str(lcg_file), "--json"])
    assert main() == 0
    auto_out = json.loads(capsys.readouterr().out)
    assert "lcg" in auto_out["attacks_run"]
    assert auto_out["solutions"][0]["predicted_next"][0] == outs[6]

    # 2. rsa subcommand
    p_rsa = int(nextprime(1 << 50))
    q_rsa = int(nextprime(1 << 51))
    n_rsa = p_rsa * q_rsa
    msg = int.from_bytes(b"CTF{cli_rsa}", "big")
    c_rsa = pow(msg, 65537, n_rsa)
    monkeypatch.setattr(
        "sys.argv",
        ["cryptohunter", "rsa", "--n", str(n_rsa), "--e", "65537", "--c", str(c_rsa), "--json"],
    )
    assert main() == 0
    rsa_out = json.loads(capsys.readouterr().out)
    assert "CTF{cli_rsa}" in rsa_out["flags"]

    # 3. hash subcommand
    digest = hashlib.sha256(b"cryptohunter").hexdigest()
    monkeypatch.setattr("sys.argv", ["cryptohunter", "hash", digest, "--json"])
    assert main() == 0
    hash_out = json.loads(capsys.readouterr().out)
    assert hash_out["cracked"] is True
    assert hash_out["plaintext"] == "cryptohunter"
