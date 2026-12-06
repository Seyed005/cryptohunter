from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import random
import threading
import zipfile

from cryptography.hazmat.primitives import padding as sym_padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from PIL import Image, PngImagePlugin
from sympy import nextprime

from app.attacks.ecc_attacks import (
    ec_mul,
    ec_pohlig_hellman,
    ecdsa_nonce_reuse,
    smart_anomalous_attack,
)
from app.attacks.lattice_attacks import (
    coppersmith_rsa_stereotyped,
    solve_biased_nonce_ecdsa,
    solve_knapsack_lll,
)
from app.attacks.oracle_attacks import (
    cbc_padding_oracle,
    ecb_byte_at_a_time,
    rsa_lsb_oracle,
)
from app.cli import main
from app.core.challenge_solver import solve_challenge
from app.core.web_solver import crawl_web_url


def test_ecc_smart_pohlig_and_ecdsa_reuse():
    # 1. Smart's anomalous curve attack on non-singular curve #E(F_101) = 101
    p, a, b = 101, 5, 29
    g = next(
        (x, y)
        for x in range(p)
        for y in range(p)
        if (y * y - (x * x * x + a * x + b)) % p == 0
    )
    k_secret = 63
    q = ec_mul(k_secret, g, a, p)
    assert smart_anomalous_attack(g, q, a, b, p) == k_secret

    # 2. Elliptic Curve Pohlig-Hellman
    # Curve y^2 = x^3 + x + 1 mod 1009 has smooth order; find order directly in test.
    p2, a2, b2 = 1009, 1, 1
    pts2 = [
        (x, y)
        for x in range(p2)
        for y in range(p2)
        if (y * y - (x * x * x + a2 * x + b2)) % p2 == 0
    ]
    order2 = len(pts2) + 1
    g2 = pts2[1]
    k2 = 173
    q2 = ec_mul(k2, g2, a2, p2)
    k2_rec = ec_pohlig_hellman(g2, q2, a2, p2, order2)
    assert ec_mul(k2_rec, g2, a2, p2) == q2

    # 3. ECDSA nonce reuse
    n_order = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
    d_true = 0x1337BEEFCAFE123456789
    k_nonce = 0x9876543210ABCDEF
    r = 0xAABBCCDDEEFF11223344556677889900
    z1 = 0x1111222233334444
    z2 = 0x5555666677778888
    s1 = (pow(k_nonce, -1, n_order) * (z1 + r * d_true)) % n_order
    s2 = (pow(k_nonce, -1, n_order) * (z2 + r * d_true)) % n_order
    rec = ecdsa_nonce_reuse(n_order, r, s1, z1, s2, z2)
    assert rec and rec["d"] == d_true and rec["k"] == k_nonce


def test_lattice_knapsack_coppersmith_and_biased_ecdsa():
    # 1. Superincreasing Merkle-Hellman Knapsack LLL
    rng = random.Random(7)
    msg_bytes = b"CTF{lll}"
    bits = [int(b) for b in "".join(f"{byte:08b}" for byte in msg_bytes)]
    w_priv = []
    running = 0
    for _ in range(len(bits)):
        nxt = running + rng.randint(5, 25)
        w_priv.append(nxt)
        running += nxt
    q_mod = running + rng.randint(50, 200)
    r_mult = 1337
    while True:
        try:
            pow(r_mult, -1, q_mod)
            break
        except ValueError:
            r_mult += 1
    pub = [(r_mult * wi) % q_mod for wi in w_priv]
    target = sum(bi * pi for bi, pi in zip(bits, pub))
    knap = solve_knapsack_lll(pub, target)
    assert knap and knap["plaintext"] == "CTF{lll}"

    # 2. Coppersmith stereotyped RSA (e=3, 3 unknown bytes in 1024-bit modulus)
    p = int(nextprime(1 << 511))
    q = int(nextprime(1 << 512))
    n = p * q
    e = 3
    prefix = b"CTF{coppersmith_ok_"
    unknown = b"x9!}"
    m_full = int.from_bytes(prefix + unknown, "big")
    c = pow(m_full, e, n)
    cop = coppersmith_rsa_stereotyped(n, e, c, prefix, len(unknown))
    assert cop and cop["plaintext"] == "CTF{coppersmith_ok_x9!}"

    # 3. Biased-nonce ECDSA Hidden Number Problem (64-bit prime order, 14-bit bias -> 12 sigs)
    n_ec = int(nextprime(1 << 64))
    d_ec = rng.randrange(1, n_ec)
    bias_bits = 14
    sigs = []
    for _ in range(12):
        k_i = rng.randrange(1, n_ec >> bias_bits)
        r_i = rng.randrange(1, n_ec)
        z_i = rng.randrange(1, n_ec)
        s_i = (pow(k_i, -1, n_ec) * (z_i + r_i * d_ec)) % n_ec
        sigs.append((r_i, s_i, z_i))
    hnp = solve_biased_nonce_ecdsa(n_ec, sigs, bias_bits=bias_bits)
    assert hnp and hnp["d"] == d_ec


def test_oracle_attacks_cbc_ecb_and_rsa_lsb():
    # 1. AES-CBC Padding Oracle (multi-block)
    key = b"0123456789abcdef"
    iv = b"fedcba9876543210"
    secret_pt = b"CTF{cbc_padding_oracle_works}"
    padder = sym_padding.PKCS7(128).padder()
    padded = padder.update(secret_pt) + padder.finalize()
    ct = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor().update(padded)

    def cbc_oracle(test_iv: bytes, block: bytes) -> bool:
        dec = Cipher(algorithms.AES(key), modes.CBC(test_iv)).decryptor().update(block)
        unp = sym_padding.PKCS7(128).unpadder()
        try:
            unp.update(dec) + unp.finalize()
            return True
        except ValueError:
            return False

    assert cbc_padding_oracle(ct, iv, cbc_oracle) == secret_pt

    # 2. AES-ECB Byte-at-a-Time Oracle
    ecb_secret = b"CTF{ecb_oracle_secret}"

    def ecb_oracle(prefix: bytes) -> bytes:
        padd = sym_padding.PKCS7(128).padder()
        data = padd.update(prefix + ecb_secret) + padd.finalize()
        return Cipher(algorithms.AES(key), modes.ECB()).encryptor().update(data)

    assert ecb_byte_at_a_time(ecb_oracle) == ecb_secret

    # 3. RSA LSB Parity Oracle
    p_r = int(nextprime(1 << 64))
    q_r = int(nextprime(1 << 65))
    n_r = p_r * q_r
    e_r = 65537
    d_r = pow(e_r, -1, (p_r - 1) * (q_r - 1))
    m_r = int.from_bytes(b"CTF{lsb}", "big")
    c_r = pow(m_r, e_r, n_r)

    def lsb_oracle(c_prime: int) -> int:
        return pow(c_prime, d_r, n_r) & 1

    lsb_res = rsa_lsb_oracle(n_r, e_r, c_r, lsb_oracle)
    assert lsb_res["solved"] is True and lsb_res["plaintext"] == "CTF{lsb}"


def test_unpacker_zip_and_png_lsb_stego(tmp_path):
    # 1. Zip containing challenge file
    zip_path = tmp_path / "bundle.zip"
    with zipfile.ZipFile(zip_path, "w") as zf:
        zf.writestr("inner/secret.txt", "CTF{zip_unpacked}")

    zip_res = solve_challenge(str(zip_path))
    assert "CTF{zip_unpacked}" in zip_res["flags_found"]

    # 2. PNG with metadata flag + RGB LSB stego flag
    img_path = tmp_path / "stego.png"
    img = Image.new("RGB", (120, 40), color=(100, 120, 140))
    payload = b"CTF{png_lsb_stego}\x00"
    bits = [int(b) for byte in payload for b in f"{byte:08b}"]
    raw_pixels = img.get_flattened_data() if hasattr(img, "get_flattened_data") else img.getdata()
    pixels = list(raw_pixels)
    new_pixels = []
    bit_idx = 0
    for r, g, b in pixels:
        if bit_idx < len(bits):
            r = (r & ~1) | bits[bit_idx]
            bit_idx += 1
        if bit_idx < len(bits):
            g = (g & ~1) | bits[bit_idx]
            bit_idx += 1
        if bit_idx < len(bits):
            b = (b & ~1) | bits[bit_idx]
            bit_idx += 1
        new_pixels.append((r, g, b))
    img.putdata(new_pixels)
    meta = PngImagePlugin.PngInfo()
    meta.add_text("Comment", "CTF{png_meta_flag}")
    img.save(img_path, pnginfo=meta)

    img_res = solve_challenge(str(img_path))
    assert "CTF{png_meta_flag}" in img_res["flags_found"]
    assert "CTF{png_lsb_stego}" in img_res["flags_found"]


def test_web_crawler_with_session_cookies():
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path == "/":
                self.send_response(200)
                self.send_header("Set-Cookie", "session=authenticated")
                self.end_headers()
                self.wfile.write(b"<a href='/vault'>Next</a>")
                return
            if self.path == "/vault":
                cookie = self.headers.get("Cookie", "")
                self.send_response(200)
                self.end_headers()
                if "session=authenticated" in cookie:
                    self.wfile.write(b"<p>CTF{crawled_with_cookie}</p>")
                else:
                    self.wfile.write(b"<p>Denied</p>")
                return
            self.send_response(404)
            self.end_headers()

        def log_message(self, format, *args):
            return

    server = HTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        res = crawl_web_url(f"http://127.0.0.1:{port}/", max_pages=5, allow_private=True)
    finally:
        server.shutdown()
        server.server_close()

    assert res["pages_crawled"] >= 2
    assert "session" in res["cookies_collected"]
    assert "CTF{crawled_with_cookie}" in res["flags_found"]


def test_cli_ecc_lattice_and_unpack(tmp_path, monkeypatch, capsys):
    # ECC smart CLI
    p, a, b = 101, 5, 29
    g = next((x, y) for x in range(p) for y in range(p) if (y * y - (x * x * x + a * x + b)) % p == 0)
    q = ec_mul(31, g, a, p)
    monkeypatch.setattr(
        "sys.argv",
        ["cryptohunter", "ecc", "--mode", "smart", "--p", "101", "--a", "5", "--b", "29", "--gx", str(g[0]), "--gy", str(g[1]), "--qx", str(q[0]), "--qy", str(q[1]), "--json"],
    )
    assert main() == 0
    assert json.loads(capsys.readouterr().out)["k"] == 31

    # Unpack CLI
    zip_path = tmp_path / "cli.zip"
    with zipfile.ZipFile(zip_path, "w") as zf:
        zf.writestr("flag.txt", "CTF{cli_unpack}")
    monkeypatch.setattr("sys.argv", ["cryptohunter", "unpack", str(zip_path), "--json"])
    assert main() == 0
    assert "CTF{cli_unpack}" in json.loads(capsys.readouterr().out)["flags_found"]
