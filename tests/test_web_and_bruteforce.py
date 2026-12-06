import base64
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import random
import string
import threading
import zlib

from app.analyzer.analyzer import analyze
from app.analyzer.decoder_registry import decode_with
from app.analyzer.detector_registry import detect_encodings
from app.attacks.bruteforce_attacks import (
    bruteforce_hash,
    bruteforce_rsa_small_message,
    bruteforce_weak_seed,
    bruteforce_xor_key,
)
from app.attacks.hash_extension import hash_length_extend
from app.attacks.web_attacks import (
    analyze_jwt,
    crack_flask_cookie,
    forge_jwt_hs256,
)
from app.ciphers.substitution import apply_substitution, break_substitution
from app.cli import main
from app.core.web_solver import solve_web_content, solve_web_url


def test_base64url_html_and_escape_decoders():
    b64u = base64.urlsafe_b64encode(b"CTF{web_b64url?}").rstrip(b"=").decode("ascii")
    assert "base64" in detect_encodings(b64u)
    assert decode_with("base64", b64u) == "CTF{web_b64url?}"

    html_enc = "&#67;&#84;&#70;&#123;html_ok&#125;"
    assert "html" in detect_encodings(html_enc)
    assert decode_with("html", html_enc) == "CTF{html_ok}"

    esc = r"\x43\x54\x46\x7bescape_ok\u007d"
    assert "escape" in detect_encodings(esc)
    assert decode_with("escape", esc) == "CTF{escape_ok}"


def test_substitution_cipher_break():
    plain = (
        "When solving classic crypto challenges in competitions, frequency analysis and "
        "simulated annealing over English bigrams and trigrams can recover the secret key "
        "from enough ciphertext even when there are no spaces or hints around the words. "
        "Here is your prize: CTF{substitution_broken}."
    )
    shuffled = "qwertyuiopasdfghjklzxcvbnm"
    cipher = apply_substitution(plain, shuffled)
    hits = break_substitution(cipher, restarts=10, steps=1500)
    assert hits
    assert "CTF{substitution_broken}" in hits[0]["output"]
    assert any("CTF{substitution_broken}" in r["output"] for r in analyze(cipher))


def test_hash_length_extension_md5_sha1_sha256():
    secret = b"super_secret_key"
    orig_data = b"user=guest"
    append_data = b"&role=admin"

    for algo, fn in (("md5", hashlib.md5), ("sha1", hashlib.sha1), ("sha256", hashlib.sha256)):
        orig_sig = fn(secret + orig_data).hexdigest()
        forged = hash_length_extend(algo, orig_sig, orig_data, append_data, len(secret))
        expected_sig = fn(secret + forged["forged_data"]).hexdigest()
        assert forged["forged_signature"] == expected_sig


def test_bruteforce_engines():
    # Salted + rule/charset hash brute-force
    salted_md5 = hashlib.md5(b"ctf_4281").hexdigest()
    res_hash = bruteforce_hash(salted_md5, charset="digits", max_len=4, salt="ctf_", salt_position="prefix")
    assert res_hash["cracked"] is True
    assert res_hash["plaintext"] == "4281"

    # Rule-based mutation
    rule_sha = hashlib.sha256(b"Secret!").hexdigest()
    res_rule = bruteforce_hash(rule_sha, wordlist=["secret"], use_rules=True)
    assert res_rule["cracked"] is True
    assert res_rule["plaintext"] == "Secret!"

    # 2-byte XOR key brute-force
    pt = b"CTF{short_xor_key_cracked}"
    ct = bytes(pt[i] ^ b"k9"[i % 2] for i in range(len(pt)))
    xor_hits = bruteforce_xor_key(ct, max_key_len=2, charset="alnum", crib=b"CTF{")
    assert xor_hits and xor_hits[0]["output"] == pt.decode()

    # Weak Python seed brute-force
    rng = random.Random(1700000123)
    pt_seed = b"CTF{weak_seed_ok}"
    ct_seed = bytes(b ^ k for b, k in zip(pt_seed, rng.randbytes(len(pt_seed))))
    seed_hit = bruteforce_weak_seed(1700000100, 1700000150, ciphertext=ct_seed)
    assert seed_hit and seed_hit["seed"] == 1700000123
    assert "CTF{weak_seed_ok}" in seed_hit["flags"]

    # Small-message RSA brute-force
    res_rsa = bruteforce_rsa_small_message(n=1000000007 * 1000000009, e=65537, c=pow(12345, 65537, 1000000007 * 1000000009), max_value=20000)
    assert res_rsa and res_rsa["m"] == 12345


def test_jwt_and_flask_cookie_attacks():
    tok = forge_jwt_hs256({"user": "guest", "note": "CTF{jwt_cracked}"}, b"ab9")
    res = analyze_jwt(tok, brute_max_len=3, charset="alnum")
    assert res["valid"] is True
    assert res["cracked"] is True
    assert res["secret"] == "ab9"
    assert "CTF{jwt_cracked}" in res["flags"]
    assert res["alg_none_token"].endswith(".")

    # Build a valid compressed Flask session cookie signed with "supersecret"
    payload_raw = zlib.compress(json.dumps({"flag": "CTF{flask_cookie_ok}"}).encode())
    p_b64 = base64.urlsafe_b64encode(payload_raw).rstrip(b"=").decode()
    ts_b64 = "ZmFrZXRz"
    signing_input = f".{p_b64}.{ts_b64}".encode()
    derived = hmac.new(b"supersecret", b"cookie-session", hashlib.sha1).digest()
    sig_b64 = base64.urlsafe_b64encode(hmac.new(derived, signing_input, hashlib.sha1).digest()).rstrip(b"=").decode()
    cookie = f".{p_b64}.{ts_b64}.{sig_b64}"

    flask_res = crack_flask_cookie(cookie)
    assert flask_res["valid"] is True
    assert flask_res["cracked"] is True
    assert flask_res["secret"] == "supersecret"
    assert "CTF{flask_cookie_ok}" in flask_res["flags"]


def test_web_solver_html_and_live_local_server():
    secret_b64 = base64.b64encode(b"CTF{html_comment_flag}").decode()
    jwt_tok = forge_jwt_hs256({"role": "admin", "secret": "CTF{jwt_web_flag}"}, b"secret")

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path == "/robots.txt":
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"Disallow: /hidden\n# " + base64.b64encode(b"CTF{robots_flag}"))
                return
            self.send_response(200)
            self.send_header("Set-Cookie", f"auth={jwt_tok}; HttpOnly")
            self.send_header("X-CTF-Hint", "&#67;&#84;&#70;&#123;header_html_flag&#125;")
            self.end_headers()
            html_body = (
                f"<html><!-- {secret_b64} -->"
                f"<input type='hidden' value='{base64.b64encode(b'CTF{hidden_input}').decode()}'/>"
                "</html>"
            ).encode()
            self.wfile.write(html_body)

        def log_message(self, format, *args):
            return

    server = HTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        res = solve_web_url(f"http://127.0.0.1:{port}/", allow_private=True)
    finally:
        server.shutdown()
        server.server_close()

    for expected in (
        "CTF{html_comment_flag}",
        "CTF{jwt_web_flag}",
        "CTF{header_html_flag}",
        "CTF{hidden_input}",
        "CTF{robots_flag}",
    ):
        assert expected in res["flags_found"]


def test_cli_jwt_bruteforce_and_hash_extend(monkeypatch, capsys):
    tok = forge_jwt_hs256({"flag": "CTF{cli_jwt}"}, b"secret")
    monkeypatch.setattr("sys.argv", ["cryptohunter", "jwt", tok, "--json"])
    assert main() == 0
    assert json.loads(capsys.readouterr().out)["secret"] == "secret"

    salted = hashlib.md5(b"s_77").hexdigest()
    monkeypatch.setattr(
        "sys.argv",
        ["cryptohunter", "bruteforce", "--hash", salted, "--salt", "s_", "--salt-pos", "prefix", "--charset", "digits", "--max-len", "2", "--json"],
    )
    assert main() == 0
    assert json.loads(capsys.readouterr().out)["plaintext"] == "77"

    sig = hashlib.sha256(b"key12345data").hexdigest()
    monkeypatch.setattr(
        "sys.argv",
        ["cryptohunter", "hash-extend", "--algo", "sha256", "--sig", sig, "--data", "data", "--append", "&admin=1", "--key-len", "8", "--json"],
    )
    assert main() == 0
    ext = json.loads(capsys.readouterr().out)
    assert ext["forged_signature"] == hashlib.sha256(b"key12345" + bytes.fromhex(ext["forged_data_hex"])).hexdigest()
