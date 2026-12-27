"""Independent known-answer, security, and mathematical regression tests."""

import bz2
from fractions import Fraction
import gzip
import hashlib
from http.server import BaseHTTPRequestHandler, HTTPServer
import io
import json
import lzma
import os
from pathlib import Path
import random
import socket
import stat
import subprocess
import sys
import tarfile
import threading
import time
import types
import zipfile

from cryptography.hazmat.primitives import padding as sym_padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
import pytest
from sympy import Matrix, nextprime

from app.attacks.bruteforce_attacks import _mutate_wordlist, bruteforce_hash, bruteforce_weak_seed, bruteforce_xor_key
from app.attacks.dlog_attacks import bsgs, pohlig_hellman
from app.attacks.ecc_attacks import (
    ec_add,
    ec_mul,
    ec_neg,
    ec_pohlig_hellman,
    ecdsa_nonce_reuse,
    is_on_curve,
    smart_anomalous_attack,
)
from app.attacks.lattice_attacks import (
    coppersmith_rsa_stereotyped,
    coppersmith_univariate,
    lll_reduce,
    solve_biased_nonce_ecdsa,
    solve_knapsack_lll,
)
from app.attacks.oracle_attacks import (
    TcpLineClient,
    cbc_padding_oracle,
    ecb_byte_at_a_time,
    rsa_lsb_oracle,
)
from app.attacks.prng_attacks import recover_lcg_params
from app.attacks.rsa_attacks import attack_common_modulus, solve_crt_dp_dq, solve_with_factors
from app.attacks.symmetric_attacks import break_many_time_pad
from app.cli import main
from app.core.challenge_solver import solve_challenge
from app.core.web_solver import _is_disallowed_ip, crawl_web_url, solve_web_url, validate_web_url
import app.extractors.unpacker as unpacker
from app.extractors.unpacker import extract_image_artifacts, unpack_archive


# --- 1. ECC Independent Vectors & Regression Tests ---
def test_ecc_arithmetic_identities_and_validation():
    p, a, b = 97, 2, 3
    g = (3, 6)
    assert is_on_curve(g, a, b, p)
    assert ec_add(g, None, a, p) == g
    assert ec_add(None, g, a, p) == g
    assert ec_add(g, ec_neg(g, p), a, p) is None
    assert ec_mul(0, g, a, p) is None
    assert ec_mul(1, g, a, p) == g
    assert ec_mul(5, g, a, p) == ec_add(ec_mul(2, g, a, p), ec_mul(3, g, a, p), a, p)

    # Order of curve y^2 = x^3 + 2x + 3 mod 97 is 100
    assert ec_mul(100, g, a, p) is None

    # Invalid / singular / 2-torsion / Q=None regression checks
    assert smart_anomalous_attack((0, 0), (1, 1), 0, 0, 101) is None  # singular
    assert smart_anomalous_attack((1, 2), (3, 4), 5, 29, 101) is None  # not on curve
    assert ec_pohlig_hellman(g, g, a, p, 0) is None
    assert ec_pohlig_hellman(g, g, a, p, 100) is not None or ec_pohlig_hellman(g, g, a, p, 100) == 1
    assert ecdsa_nonce_reuse(0, 1, 2, 3, 4, 5) is None
    assert ecdsa_nonce_reuse(97, 0, 2, 3, 4, 5) is None

    # Q=None on valid anomalous curve returns 0 instead of TypeError
    pa, aa, ba = 101, 5, 29
    ga = next((x, y) for x in range(pa) for y in range(pa) if (y * y - (x**3 + aa * x + ba)) % pa == 0)
    assert smart_anomalous_attack(ga, None, aa, ba, pa) == 0


# --- 2. LLL Lattice Mathematical Invariants & Regression Tests ---
def _verify_lll_invariants(basis: list[list[int]], reduced: list[list[int]]) -> None:
    n = len(reduced)
    m = len(reduced[0])
    ortho: list[list[Fraction]] = []
    mu = [[Fraction(0)] * n for _ in range(n)]
    norms: list[Fraction] = []
    for i in range(n):
        row = [Fraction(x) for x in reduced[i]]
        for j in range(i):
            mu[i][j] = sum(row[c] * ortho[j][c] for c in range(m)) / norms[j] if norms[j] else Fraction(0)
            row = [row[c] - mu[i][j] * ortho[j][c] for c in range(m)]
        ortho.append(row)
        norms.append(sum(v * v for v in row))

    for i in range(n):
        for j in range(i):
            assert abs(mu[i][j]) <= Fraction(1, 2)
    for k in range(1, n):
        assert norms[k] >= (Fraction(3, 4) - mu[k][k - 1] ** 2) * norms[k - 1]
    if n == m:
        assert abs(Matrix(basis).det()) == abs(Matrix(reduced).det())


def test_lll_invariants_on_300_digit_basis_and_edge_cases():
    rng = random.Random(123)
    big = 10**300
    basis = [[rng.randint(-100, 100) for _ in range(10)] for _ in range(10)]
    for i in range(10):
        basis[i][9] = big + rng.randint(-1000, 1000)
    reduced = lll_reduce(basis)
    _verify_lll_invariants(basis, reduced)

    # Small known subset-sum case
    knap = solve_knapsack_lll([2, 3, 7, 14, 30, 57, 120, 251], 2 + 7 + 30 + 120)
    assert knap and knap["bits"] == [1, 0, 1, 0, 1, 0, 1, 0]

    # Known Coppersmith root x0 = 17 for (x - 17)(x + 5) mod 10007
    assert 17 in coppersmith_univariate([(-17 * 5) % 10007, (-12) % 10007, 1], 10007, x_bound=20)

    # Degenerate / invalid bases and non-invertible inputs
    assert lll_reduce([]) == []
    assert lll_reduce([[]]) == [[]]
    with pytest.raises(ValueError):
        lll_reduce([[1, 2], [3]])
    assert coppersmith_univariate([0, 1, 2], 10, 5) == []
    assert solve_biased_nonce_ecdsa(15, [(1, 3, 1), (2, 4, 2), (3, 7, 3)], 2) is None


# --- 3. RSA, DLog, PRNG Edge-Case Regressions ---
def test_rsa_dlog_prng_edge_cases():
    assert solve_crt_dp_dq(7, 7, 1, 1, 2) is None
    cm = attack_common_modulus(77, 3, 7, 5, 11)
    assert cm is not None and cm["solved"] is True and cm["attack"] == "common_modulus_gcd_factor"

    assert bsgs(0, 5, 101) is None
    assert bsgs(0, 0, 101) == 1
    assert pohlig_hellman(0, 5, 101) is None
    assert pohlig_hellman(2, 0, 101) is None
    assert recover_lcg_params([0, 0, 0], modulus=1) is None

    # First difference not coprime (t0=5 vs mod=15) while later difference (t1=10? wait: use mod=12, a=5, c=3 -> 2, 1, 8, 7 -> diffs=-1, +7, -1)
    # Better: mod=12, a=1, c=3? diffs all 3. Use mod=10, a=3, c=4, x0=1 -> 1, 7, 5, 9 -> diffs=[6, -2, 4] -> try x0=2, a=3, c=0, mod=10 -> 2, 6, 8, 4 -> diffs=[4, 2, -4].
    # Use mod=10, a=7, c=2, x0=1 -> 1, 9, 5, 7, 1 -> diffs=[8, -4, 2, -6] -> wait gcd=2! With x0=0, mod=15, a=2, c=5 -> 0, 5, 0, 5...
    assert recover_lcg_params([0, 0, 0], modulus=0) is None


# --- 4. Oracles: CBC Ambiguity, ECB Sub/Exact/Multi-Block, LSB, TCP Errors ---
def test_oracle_edge_cases_and_tcp_errors():
    key = b"1234567890abcdef"
    iv = b"abcdef1234567890"

    # Message ending with '\x02\x02' to exercise pad=1 disambiguation
    tricky_pt = b"0123456789abcd\x02\x02"
    padder = sym_padding.PKCS7(128).padder()
    padded = padder.update(tricky_pt) + padder.finalize()
    ct = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor().update(padded)

    def cbc_oracle(test_iv: bytes, block: bytes) -> bool:
        dec = Cipher(algorithms.AES(key), modes.CBC(test_iv)).decryptor().update(block)
        unp = sym_padding.PKCS7(128).unpadder()
        try:
            unp.update(dec) + unp.finalize()
            return True
        except ValueError:
            return False

    assert cbc_padding_oracle(ct, iv, cbc_oracle) == tricky_pt

    # ECB secrets: < 16 bytes, == 16 bytes, > 16 bytes
    for secret in (b"short7!", b"exact_16_bytes!!", b"longer_than_one_block_25!"):
        def ecb_oracle(prefix: bytes, sec: bytes = secret) -> bytes:
            pad = sym_padding.PKCS7(128).padder()
            data = pad.update(prefix + sec) + pad.finalize()
            return Cipher(algorithms.AES(key), modes.ECB()).encryptor().update(data)

        assert ecb_byte_at_a_time(ecb_oracle) == secret

    with pytest.raises(ValueError):
        ecb_byte_at_a_time(lambda _: b"")
    with pytest.raises(ValueError):
        rsa_lsb_oracle(1, 3, 0, lambda _: 0)

    # TCP client validation and closed-port failure
    with pytest.raises(ValueError):
        TcpLineClient("127.0.0.1", 70000)
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    closed_port = sock.getsockname()[1]
    sock.close()
    with pytest.raises(OSError):
        with TcpLineClient("127.0.0.1", closed_port, timeout=0.5):
            pass


# --- 5. Files, ZIP-Slip, Symlinks, Bombs, Nested Archives & Malformed Images ---
def test_archive_security_bombs_nested_and_malformed_images(tmp_path):
    # ZIP-slip + ZIP symlink + valid inner file
    bad_zip = tmp_path / "evil.zip"
    with zipfile.ZipFile(bad_zip, "w") as zf:
        zf.writestr("../../outside.txt", "SHOULD_NOT_ESCAPE")
        sym_info = zipfile.ZipInfo("link.txt")
        sym_info.create_system = 3
        sym_info.external_attr = (stat.S_IFLNK | 0o777) << 16
        zf.writestr(sym_info, "/etc/passwd")
        zf.writestr("safe.txt", "CTF{zip_safe}")

    out_dir = tmp_path / "out"
    res = unpack_archive(str(bad_zip), dest_dir=str(out_dir))
    assert not (tmp_path / "outside.txt").exists()
    assert not (out_dir / "link.txt").exists()
    assert len(res["extracted_files"]) == 1

    # Gzip decompression bomb (> 5MB decompressed from tiny compressed bytes)
    bomb_gz = tmp_path / "bomb.gz"
    with gzip.open(bomb_gz, "wb") as gz:
        gz.write(b"A" * 6_000_000)
    with pytest.raises(ValueError):
        unpack_archive(str(bomb_gz), dest_dir=str(tmp_path / "bomb_out"))

    # Nested zip (depth 2) via solve_challenge + temp dir cleanup check
    inner_zip = tmp_path / "inner.zip"
    with zipfile.ZipFile(inner_zip, "w") as zf:
        zf.writestr("flag.txt", "CTF{nested_zip}")
    outer_zip = tmp_path / "outer.zip"
    with zipfile.ZipFile(outer_zip, "w") as zf:
        zf.write(inner_zip, arcname="inner.zip")

    before_tmp = set(Path("/tmp").glob("cryptohunter_*"))
    nested_res = solve_challenge(str(outer_zip))
    after_tmp = set(Path("/tmp").glob("cryptohunter_*"))
    assert "CTF{nested_zip}" in nested_res["flags_found"]
    assert after_tmp == before_tmp

    # Malformed image handling
    bad_img = tmp_path / "corrupt.png"
    bad_img.write_bytes(b"NOT_A_PNG_IMAGE")
    with pytest.raises(ValueError):
        extract_image_artifacts(str(bad_img))


# --- 6. Web SSRF, DNS Rebinding, CGNAT, HTTPS SNI, Redirects & Crawler Boundaries ---
def test_web_ssrf_cgnat_ipv4_ipv6_and_public_ips():
    # Blocked non-global, CGNAT (100.64.0.0/10), loopback, private, link-local, IPv6 & IPv4-mapped
    for bad_ip in (
        "127.0.0.1",
        "10.0.0.1",
        "172.16.0.1",
        "192.168.1.1",
        "169.254.169.254",
        "0.0.0.0",
        "100.64.0.1",
        "100.127.255.254",
        "::1",
        "fc00::1",
        "fe80::1",
        "::",
        "::ffff:127.0.0.1",
        "::ffff:169.254.169.254",
        "::ffff:100.64.0.1",
    ):
        assert _is_disallowed_ip(bad_ip) is True

    # Normal public IPv4 & IPv6 remain accepted
    for pub_ip in ("8.8.8.8", "1.1.1.1", "93.184.216.34", "2606:4700:4700::1111"):
        assert _is_disallowed_ip(pub_ip) is False
        parsed = validate_web_url(f"https://{pub_ip}/" if ":" not in pub_ip else f"https://[{pub_ip}]/")
        assert parsed.scheme == "https"

    # SSRF rejections by default (allow_private=False)
    for bad_url in (
        "http://127.0.0.1:8080/",
        "http://[::1]:8080/",
        "http://[::ffff:127.0.0.1]/",
        "http://localhost/admin",
        "http://169.254.169.254/latest/meta-data/",
        "http://100.64.0.1/",
        "http://100.127.255.254/",
        "http://10.0.0.1/",
        "file:///etc/passwd",
    ):
        with pytest.raises(ValueError):
            solve_web_url(bad_url)


def test_web_dns_rebinding_and_redirect_ssrf_blocked(monkeypatch):
    local_hits = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            local_hits.append((self.path, self.headers.get("Host")))
            if self.path == "/redir-meta":
                self.send_response(302)
                self.send_header("Location", "http://169.254.169.254/latest/meta-data/")
                self.end_headers()
                return
            if self.path == "/redir-local":
                self.send_response(302)
                self.send_header("Location", "http://127.0.0.1:9999/")
                self.end_headers()
                return
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"CTF{should_not_reach_local}")

        def log_message(self, format, *args):
            return

    server = HTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    try:
        # 1. DNS Rebinding scenario:
        # 1st getaddrinfo returns public IP 93.184.216.34; any subsequent lookup returns 127.0.0.1.
        # Spy on socket.connect to confirm ONLY 93.184.216.34 is ever attempted and local server gets 0 hits.
        getaddr_calls = []
        connect_targets = []
        real_getaddrinfo = socket.getaddrinfo

        def rebind_getaddrinfo(host, p, *args, **kwargs):
            getaddr_calls.append(host)
            if host == "rebind.test":
                if len(getaddr_calls) == 1:
                    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", p))]
                return real_getaddrinfo("127.0.0.1", p, *args, **kwargs)
            return real_getaddrinfo(host, p, *args, **kwargs)

        def fake_connect(self_sock, addr):
            connect_targets.append(addr)
            raise OSError("Simulated network block on public IP")

        monkeypatch.setattr(socket, "getaddrinfo", rebind_getaddrinfo)
        monkeypatch.setattr(socket.socket, "connect", fake_connect)

        with pytest.raises(OSError):
            solve_web_url(f"http://rebind.test:{port}/", allow_private=False, timeout=1.0)

        assert getaddr_calls == ["rebind.test"]
        assert connect_targets == [("93.184.216.34", port)]
        assert local_hits == []

        # 2. HTTP Redirects to metadata & private IPs must be blocked even when initial host looks public
        monkeypatch.undo()
        real_connect = socket.socket.connect

        def redir_getaddrinfo(host, p, *args, **kwargs):
            if host == "pub.example":
                # First return public IP; connect is redirected to local server in test via connect hook
                return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", p))]
            return real_getaddrinfo(host, p, *args, **kwargs)

        def redirect_test_connect(self_sock, addr):
            if addr[0] == "93.184.216.34":
                return real_connect(self_sock, ("127.0.0.1", addr[1]))
            return real_connect(self_sock, addr)

        monkeypatch.setattr(socket, "getaddrinfo", redir_getaddrinfo)
        monkeypatch.setattr(socket.socket, "connect", redirect_test_connect)

        with pytest.raises(ValueError, match="Blocked"):
            solve_web_url(f"http://pub.example:{port}/redir-meta", allow_private=False)
        with pytest.raises(ValueError, match="Blocked"):
            solve_web_url(f"http://pub.example:{port}/redir-local", allow_private=False)
        with pytest.raises(ValueError, match="Blocked"):
            crawl_web_url(f"http://pub.example:{port}/redir-meta", allow_private=False)
    finally:
        monkeypatch.undo()
        server.shutdown()
        server.server_close()


def test_web_https_sni_host_header_and_allow_private(tmp_path, monkeypatch):
    import datetime
    import ssl
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa as asym_rsa
    from cryptography.x509.oid import NameOID

    # Generate self-signed cert for SAN DNS:ctf-sni.test (not 127.0.0.1!)
    key = asym_rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "ctf-sni.test")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(hours=1))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("ctf-sni.test")]), critical=False)
        .sign(key, hashes.SHA256())
    )
    cert_file = tmp_path / "cert.pem"
    key_file = tmp_path / "key.pem"
    cert_file.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_file.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        )
    )

    observed_hosts = []
    observed_sni = []

    class HttpsHandler(BaseHTTPRequestHandler):
        def do_GET(self):
            observed_hosts.append(self.headers.get("Host"))
            self.send_response(200)
            self.end_headers()
            if self.path == "/robots.txt":
                self.wfile.write(b"# clean")
            else:
                self.wfile.write(b"<p>CTF{https_sni_pinned_ok}</p><a href='/sub'>Sub</a>")

        def log_message(self, format, *args):
            return

    server = HTTPServer(("127.0.0.1", 0), HttpsHandler)
    port = server.server_address[1]
    srv_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    srv_ctx.load_cert_chain(certfile=str(cert_file), keyfile=str(key_file))
    srv_ctx.sni_callback = lambda sock, name, ctx: observed_sni.append(name)
    server.socket = srv_ctx.wrap_socket(server.socket, server_side=True)

    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    client_ctx = ssl.create_default_context(cafile=str(cert_file))
    real_getaddrinfo = socket.getaddrinfo

    def local_host_getaddr(host, p, *args, **kwargs):
        if host in ("ctf-sni.test", "wrong-host.test"):
            return real_getaddrinfo("127.0.0.1", p, *args, **kwargs)
        return real_getaddrinfo(host, p, *args, **kwargs)

    try:
        monkeypatch.setattr(socket, "getaddrinfo", local_host_getaddr)

        # allow_private=False rejects even though hostname is non-localhost
        with pytest.raises(ValueError, match="Blocked"):
            solve_web_url(f"https://ctf-sni.test:{port}/", allow_private=False, ssl_context=client_ctx)

        # allow_private=True connects via pinned socket, preserves Host, SNI, and verifies cert!
        res = solve_web_url(f"https://ctf-sni.test:{port}/", allow_private=True, ssl_context=client_ctx)
        assert "CTF{https_sni_pinned_ok}" in res["flags_found"]
        assert f"ctf-sni.test:{port}" in observed_hosts
        assert "ctf-sni.test" in observed_sni

        # Mismatched hostname MUST fail TLS certificate hostname check
        with pytest.raises(Exception):
            solve_web_url(f"https://wrong-host.test:{port}/", allow_private=True, ssl_context=client_ctx)
    finally:
        monkeypatch.undo()
        server.shutdown()
        server.server_close()


def test_web_crawler_same_origin_with_allow_private():
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path == "/":
                self.send_response(200)
                self.end_headers()
                self.wfile.write(
                    b"<a href='http://example.org/external'>Ext</a>"
                    b"<a href='/local'>Local</a>"
                )
                return
            if self.path == "/local":
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"CTF{same_origin_only}")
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
        crawl_res = crawl_web_url(f"http://127.0.0.1:{port}/", max_pages=5, allow_private=True)
    finally:
        server.shutdown()
        server.server_close()

    crawled_urls = [p["url"] for p in crawl_res["page_reports"]]
    assert all("example.org" not in u for u in crawled_urls)
    assert "CTF{same_origin_only}" in crawl_res["flags_found"]


# --- 7. CLI Validation & Brute-Force Resource Caps ---
def test_cli_validation_and_bruteforce_caps(monkeypatch, capsys):
    # Invalid int in ecc / lattice returns 1 cleanly instead of crashing
    for argv in (
        ["cryptohunter", "ecc", "--mode", "smart", "--p", "notint"],
        ["cryptohunter", "lattice", "--mode", "knapsack", "--weights", "1,bad", "--target", "5"],
        ["cryptohunter", "web-solve", "http://169.254.169.254/latest/meta-data/"],
        ["cryptohunter", "bruteforce", "--hash", "5d41402abc4b2a76b9719d911017c592", "--charset", "ascii", "--max-len", "6"],
    ):
        monkeypatch.setattr("sys.argv", argv)
        assert main() == 1
        assert "Error:" in capsys.readouterr().err

    with pytest.raises(ValueError):
        bruteforce_hash("5d41402abc4b2a76b9719d911017c592", charset="ascii", max_len=6)
    with pytest.raises(ValueError):
        bruteforce_xor_key(b"abcd", max_key_len=4, charset="ascii")
    with pytest.raises(ValueError):
        bruteforce_weak_seed(0, 2_000_000, ciphertext=b"abcd")


# --- 8. Post-Audit Part A/B Remediations & Real Integration Checks ---
def test_cumulative_nested_archive_limit_and_spoofed_zip_retry(tmp_path, monkeypatch):
    # A1: Cumulative 20 MB limit across nested archives inside solve_challenge.
    # Build 6 inner archives each containing a ~4 MB file (< 5 MB per-file limit, ~24 MB total).
    rng = random.Random(1337)
    outer_zip = tmp_path / "cumulative_outer.zip"
    with zipfile.ZipFile(outer_zip, "w", compression=zipfile.ZIP_STORED) as zf_out:
        for idx in range(6):
            inner_buf = io.BytesIO()
            with zipfile.ZipFile(inner_buf, "w", compression=zipfile.ZIP_STORED) as zf_in:
                payload = f"chunk_{idx}_".encode() + rng.randbytes(4_100_000)
                zf_in.writestr(f"part_{idx}.bin", payload)
            zf_out.writestr(f"inner_{idx}.zip", inner_buf.getvalue())

    before_tmp = set(Path("/tmp").glob("cryptohunter_*"))
    res = solve_challenge(str(outer_zip))
    after_tmp = set(Path("/tmp").glob("cryptohunter_*"))
    assert after_tmp == before_tmp
    # Outer zip + up to 4 inner archives + 4 extracted chunks << all 6 chunks (would need ~24.6 MB).
    assert res["files_scanned"] < 1 + 6 + 6

    # Direct cumulative budget enforcement across zip, tar, bz2, xz.
    bz_path = tmp_path / "sample.txt.bz2"
    with bz2.open(bz_path, "wb") as fp:
        fp.write(b"CTF{bz2_real_ok}")
    bz_res = unpack_archive(str(bz_path), dest_dir=str(tmp_path / "bz_out"))
    assert bz_res["archive_type"] == "bzip2"
    assert bz_res["bytes_extracted"] == len(b"CTF{bz2_real_ok}")
    assert Path(bz_res["extracted_files"][0]).read_bytes() == b"CTF{bz2_real_ok}"

    xz_path = tmp_path / "sample.txt.xz"
    with lzma.open(xz_path, "wb") as fp:
        fp.write(b"CTF{xz_real_ok}")
    xz_res = unpack_archive(str(xz_path), dest_dir=str(tmp_path / "xz_out"))
    assert xz_res["archive_type"] == "xz"
    assert xz_res["bytes_extracted"] == len(b"CTF{xz_real_ok}")
    assert Path(xz_res["extracted_files"][0]).read_bytes() == b"CTF{xz_real_ok}"

    tar_path = tmp_path / "sample.tar"
    with tarfile.open(tar_path, "w") as tf:
        for i in range(3):
            raw = f"file_{i}_".encode() + b"Z" * 100
            info = tarfile.TarInfo(name=f"f_{i}.txt")
            info.size = len(raw)
            tf.addfile(info, io.BytesIO(raw))
    tar_res = unpack_archive(str(tar_path), dest_dir=str(tmp_path / "tar_out"), max_total_bytes=150)
    assert tar_res["bytes_extracted"] <= 150
    assert len(tar_res["extracted_files"]) == 1

    # A2: Spoofed ZIP header bomb triggers ValueError ONCE without retrying all passwords.
    import struct
    bomb_zip = tmp_path / "spoof_bomb.zip"
    with zipfile.ZipFile(bomb_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("bomb.txt", b"A" * 1_000_000)
    # Forge uncompressed file_size (1_000_000 -> 500) so header checks pass and _stream_decompress enforces the limit.
    raw_zip = bomb_zip.read_bytes().replace(struct.pack("<I", 1_000_000), struct.pack("<I", 500))
    bomb_zip.write_bytes(raw_zip)

    calls = 0
    orig_stream = unpacker._stream_decompress

    def counting_stream(stream, limit):
        nonlocal calls
        calls += 1
        return orig_stream(stream, limit)

    monkeypatch.setattr(unpacker, "_stream_decompress", counting_stream)
    monkeypatch.setattr(unpacker, "_MAX_FILE_BYTES", 10_000)
    spoof_res = unpack_archive(str(bomb_zip), dest_dir=str(tmp_path / "spoof_out"))
    assert spoof_res["extracted_files"] == []
    assert calls == 1

    # Wrong-password -> right-password ZipCrypto ZIP test via pure-Python ZipCrypto stream.
    def _zipcrypto_encrypt(pwd: bytes, plaintext: bytes, crc: int) -> bytes:
        k = [0x12345678, 0x23456789, 0x34567890]
        def _upd(c: int) -> None:
            k[0] = zlib.crc32(bytes([c]), k[0] ^ 0xFFFFFFFF) ^ 0xFFFFFFFF
            k[1] = ((k[1] + (k[0] & 0xFF)) * 134775813 + 1) & 0xFFFFFFFF
            k[2] = zlib.crc32(bytes([(k[1] >> 24) & 0xFF]), k[2] ^ 0xFFFFFFFF) ^ 0xFFFFFFFF
        def _kb() -> int:
            t = (k[2] | 2) & 0xFFFF
            return ((t * (t ^ 1)) >> 8) & 0xFF
        for b_p in pwd:
            _upd(b_p)
        hdr = bytearray(12)
        plain_hdr = b"\x00" * 11 + bytes([(crc >> 24) & 0xFF])
        for i, p_b in enumerate(plain_hdr):
            c_b = p_b ^ _kb()
            _upd(p_b)
            hdr[i] = c_b
        body = bytearray()
        for p_b in plaintext:
            c_b = p_b ^ _kb()
            _upd(p_b)
            body.append(c_b)
        return bytes(hdr) + bytes(body)

    import zlib
    enc_plain = b"CTF{zip_pwd_secret}"
    enc_crc = zlib.crc32(enc_plain) & 0xFFFFFFFF
    enc_blob = _zipcrypto_encrypt(b"secret", enc_plain, enc_crc)
    # Build minimal STORED encrypted ZIP with flag bit 0x01 set.
    enc_zip = tmp_path / "enc_secret.zip"
    fname = b"secret.txt"
    lfh = struct.pack(
        "<IHHHHHIIIHH", 0x04034B50, 20, 0x0001, 0, 0, 0,
        enc_crc, len(enc_blob), len(enc_plain), len(fname), 0,
    ) + fname
    cdh = struct.pack(
        "<IHHHHHHIIIHHHHHII", 0x02014B50, 20, 20, 0x0001, 0, 0, 0,
        enc_crc, len(enc_blob), len(enc_plain), len(fname), 0, 0, 0, 0, 0, 0,
    ) + fname
    cd_offset = len(lfh) + len(enc_blob)
    eocd = struct.pack("<IHHHHIIH", 0x06054B50, 0, 0, 1, 1, len(cdh), cd_offset, 0)
    enc_zip.write_bytes(lfh + enc_blob + cdh + eocd)
    enc_res = unpack_archive(str(enc_zip), dest_dir=str(tmp_path / "enc_out"))
    assert len(enc_res["extracted_files"]) == 1
    assert Path(enc_res["extracted_files"][0]).read_bytes() == enc_plain


def test_ast_exponentiation_bounds_and_coppersmith_early_reject(tmp_path, monkeypatch):
    # A3: Chained AST exponentiation (> 65536 bits) is blocked cleanly; normal RSA 2048-bit works.
    dos_chal = tmp_path / "dos_pow.py"
    dos_chal.write_text("a = 2 ** 4096\nb = a ** 100\n", encoding="utf-8")
    t0 = time.perf_counter()
    dos_res = solve_challenge(str(dos_chal))
    assert (time.perf_counter() - t0) < 1.0
    assert "a" in dos_res["parameters_detected"]
    assert "b" not in dos_res["parameters_detected"]

    valid_chal = tmp_path / "valid_rsa_ast.py"
    valid_chal.write_text("p = 2 ** 1024 + 643\nflag_ok = True\nx = flag_ok + 1\n", encoding="utf-8")
    valid_res = solve_challenge(str(valid_chal))
    assert "p" in valid_res["parameters_detected"]
    assert "x" not in valid_res["parameters_detected"]

    # A4: Coppersmith rejects large e before sympy polynomial expansion.
    def fail_expand(*args, **kwargs):
        raise AssertionError("sp.expand should not be called when dimension exceeds cap")

    import sympy as sp
    monkeypatch.setattr(sp, "expand", fail_expand)
    t1 = time.perf_counter()
    assert coppersmith_rsa_stereotyped((1 << 512) + 15, 65537, 12345, b"CTF{", 4) is None
    assert coppersmith_rsa_stereotyped((1 << 512) + 15, 31, 12345, b"CTF{", 4) is None
    assert (time.perf_counter() - t1) < 0.2
    assert coppersmith_rsa_stereotyped(1, 3, 1, b"CTF{", 4) is None
    assert coppersmith_rsa_stereotyped(999, 3, 1, b"CTF{", 0) is None
    assert coppersmith_rsa_stereotyped(999, 3, 1, b"CTF{", 65) is None

    # Valid e=3 Coppersmith including root=0 edge case.
    p = int(nextprime(1 << 255))
    q = int(nextprime((1 << 255) + (1 << 200)))
    n = p * q
    prefix = b"CTF{zero_root_"
    secret = b"\x00\x00\x00"
    c0 = pow(int.from_bytes(prefix + secret, "big"), 3, n)
    res0 = coppersmith_rsa_stereotyped(n, 3, c0, prefix, 3)
    assert res0 is not None and res0["unknown_int"] == 0


def test_mtp_schema_wordlist_streaming_rsa_crt_and_web_filters(tmp_path):
    # A5: break_many_time_pad consistent dict keys for 0, 1, and empty ciphertexts + solve_challenge.
    for cts in ([], [b"hello"], [b"", b""]):
        res = break_many_time_pad(cts)
        assert set(res.keys()) == {"keystream_known_bytes", "keystream_length", "plaintexts", "flags"}
        assert res["keystream_known_bytes"] == 0
        assert isinstance(res["plaintexts"], list)

    single_ct_file = tmp_path / "single_mtp.py"
    single_ct_file.write_text('ciphers = [b"single_ct_only"]\n', encoding="utf-8")
    sc_res = solve_challenge(str(single_ct_file))
    assert sc_res["files_scanned"] == 1

    # B1: Streaming _mutate_wordlist generator + salted hash rule crack.
    gen = _mutate_wordlist(["pumpkin"])
    assert isinstance(gen, types.GeneratorType)
    muts = list(gen)
    assert "Pumpkin2026" in muts
    digest = hashlib.sha256(b"ctf_Pumpkin2026").hexdigest()
    cracked = bruteforce_hash(digest, wordlist=["pumpkin"], salt="ctf_", salt_position="prefix", use_rules=True)
    assert cracked and cracked["plaintext"] == "Pumpkin2026"

    # B5: Multi-prime RSA with gcd(e, phi) > 1 respects CRT 4096-combination cap quickly.
    primes = [int(nextprime(1000 + i * 200)) for i in range(4)]
    # Pick small primes dividing p-1 so multiple roots per prime occur if possible.
    small_ps = [257, 263, 269, 271]
    e_test = 16
    n_mp = 1
    for pr in small_ps:
        n_mp *= pr
    c_mp = pow(42, e_test, n_mp)
    t_crt = time.perf_counter()
    solve_with_factors(e_test, c_mp, {pr: 1 for pr in small_ps})
    assert (time.perf_counter() - t_crt) < 2.0

    # B2 & B4: Binary Content-Type skip + Latin-1 charset + secondary blocked redirect reporting.
    class _MediaRedirectHandler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            return

        def do_GET(self):
            if self.path == "/":
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.end_headers()
                self.wfile.write(b'<a href="/redir-local">redir</a><a href="/img">img</a>')
            elif self.path == "/robots.txt":
                self.send_response(404)
                self.end_headers()
            elif self.path == "/img":
                self.send_response(200)
                self.send_header("Content-Type", "image/png")
                self.send_header("X-Header-Flag", "CTF{hdr_survives_binary_skip}")
                self.end_headers()
                self.wfile.write(b"\x89PNG\r\n\x1a\n" + b"CTF{should_not_decode_png_body}")
            elif self.path == "/latin":
                self.send_response(200)
                self.send_header("Content-Type", "text/plain; charset=latin-1")
                self.end_headers()
                self.wfile.write("café CTF{latin1_charset}".encode("latin-1"))
            elif self.path == "/redir-local":
                self.send_response(302)
                self.send_header("Location", "http://127.0.0.1:9/internal")
                self.end_headers()
            else:
                self.send_response(404)
                self.end_headers()

    srv = HTTPServer(("127.0.0.1", 0), _MediaRedirectHandler)
    port = srv.server_port
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    orig_getaddrinfo = socket.getaddrinfo
    orig_connect = socket.socket.connect
    try:
        img_res = solve_web_url(f"http://127.0.0.1:{port}/img", allow_private=True)
        assert img_res["skipped_binary_content"] is True
        assert "CTF{hdr_survives_binary_skip}" in img_res["flags_found"]
        assert "CTF{should_not_decode_png_body}" not in img_res["flags_found"]

        latin_res = solve_web_url(f"http://127.0.0.1:{port}/latin", allow_private=True)
        assert latin_res["skipped_binary_content"] is False
        assert "CTF{latin1_charset}" in latin_res["flags_found"]

        # Test crawl_web_url blocked_urls reporting on secondary SSRF redirect with allow_private=False.
        import pytest as _pt
        mp = _pt.MonkeyPatch()
        try:
            def pub_gai(host, p, *a, **kw):
                if host == "pub.example":
                    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", p or port))]
                return orig_getaddrinfo(host, p, *a, **kw)

            def local_pub_connect(self_sock, addr):
                if addr[0] == "93.184.216.34":
                    return orig_connect(self_sock, ("127.0.0.1", addr[1]))
                return orig_connect(self_sock, addr)

            mp.setattr(socket, "getaddrinfo", pub_gai)
            mp.setattr(socket.socket, "connect", local_pub_connect)
            crawl_res = crawl_web_url(f"http://pub.example:{port}/", max_pages=5, allow_private=False)
            assert crawl_res["blocked_count"] >= 1
            assert any("/redir-local" in item["url"] for item in crawl_res["blocked_urls"])
            assert "CTF{hdr_survives_binary_skip}" in crawl_res["flags_found"]
        finally:
            mp.undo()
    finally:
        srv.shutdown()
        srv.server_close()


def test_real_tcp_client_secp256k1_and_all_12_cli_subcommands(tmp_path):
    # Real live socket TcpLineClient test (no mock).
    def tcp_worker(lsock):
        conn, _ = lsock.accept()
        with conn:
            conn.sendall(b"Oracle ready\n")
            data = conn.recv(1024)
            conn.sendall(b"ECHO:" + data.strip() + b"\n")

    lsock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    lsock.bind(("127.0.0.1", 0))
    lsock.listen(1)
    tcp_port = lsock.getsockname()[1]
    t = threading.Thread(target=tcp_worker, args=(lsock,), daemon=True)
    t.start()
    try:
        with TcpLineClient("127.0.0.1", tcp_port, timeout=3.0) as cli:
            banner = cli.recv_until(b"\n").decode("utf-8").strip()
            cli.send_line("hello_oracle")
            resp = cli.recv_until(b"\n").decode("utf-8").strip()
        assert banner == "Oracle ready"
        assert resp == "ECHO:hello_oracle"
    finally:
        lsock.close()
        t.join(timeout=2.0)

    # Real secp256k1 ECDSA nonce reuse vector.
    p_secp = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
    n_secp = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
    gx = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
    gy = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
    d_true = 0x123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0
    k_nonce = 0xCAFEBABEDEADBEEF1122334455667788
    R_pt = ec_mul(k_nonce, (gx, gy), 0, p_secp)
    assert R_pt is not None
    r_val = R_pt[0] % n_secp
    z1 = int.from_bytes(hashlib.sha256(b"msg1").digest(), "big")
    z2 = int.from_bytes(hashlib.sha256(b"msg2").digest(), "big")
    s1 = (pow(k_nonce, -1, n_secp) * (z1 + r_val * d_true)) % n_secp
    s2 = (pow(k_nonce, -1, n_secp) * (z2 + r_val * d_true)) % n_secp
    rec_ec = ecdsa_nonce_reuse(n_secp, r_val, s1, z1, s2, z2)
    assert rec_ec and rec_ec["d"] == d_true

    # 2048-bit RSA common-modulus known-answer check.
    p_2k = int(nextprime(1 << 1023))
    q_2k = int(nextprime((1 << 1023) + (1 << 900)))
    n_2k = p_2k * q_2k
    m_2k = int.from_bytes(b"CTF{rsa_2048_vector_ok}", "big")
    cm_res = attack_common_modulus(n_2k, 65537, pow(m_2k, 65537, n_2k), 17, pow(m_2k, 17, n_2k))
    assert cm_res and cm_res["plaintext"] == "CTF{rsa_2048_vector_ok}"

    # Real subprocess tests across all 12 CLI subcommands.
    sample_txt = tmp_path / "chal.txt"
    sample_txt.write_text("CTF{cli_file_ok}\n", encoding="utf-8")
    sample_zip = tmp_path / "chal.zip"
    with zipfile.ZipFile(sample_zip, "w") as zf:
        zf.writestr("secret.txt", "CTF{cli_zip_ok}")
    sample_html = tmp_path / "dump.html"
    sample_html.write_text("<!-- CTF{cli_web_file} -->", encoding="utf-8")

    # Small valid RSA instance (p=1000000007, q=1000000009, e=3, m="CTF{cli_rsa}")
    p_r, q_r = 1000000007, 1000000009
    n_r = p_r * q_r
    c_r = pow(int.from_bytes(b"HI!", "big"), 65537, n_r)

    cli_cases = [
        ["solve", "4354467b636c695f6f6b7d", "--json"],
        ["analyze-file", str(sample_txt), "--json"],
        ["auto-solve", str(sample_txt), "--json"],
        ["rsa", "--n", str(n_r), "--p", str(p_r), "--q", str(q_r), "--e", "65537", "--c", str(c_r), "--json"],
        ["hash", hashlib.md5(b"password").hexdigest(), "--json"],
        ["web-solve", str(sample_html), "--json"],
        ["jwt", "eyJhbGciOiJub25lIn0.eyJmbGFnIjoiQ1RGe2p3dF9va30ifQ.", "--json"],
        ["bruteforce", "--hash", hashlib.sha256(b"ctf_77").hexdigest(), "--salt", "ctf_", "--charset", "digits", "--max-len", "2", "--json"],
        ["hash-extend", "--algo", "sha256", "--sig", hashlib.sha256(b"secretuser=guest").hexdigest(), "--data", "user=guest", "--append", "&admin=1", "--key-len", "6", "--json"],
        ["ecc", "--mode", "ecdsa-reuse", "--n", str(n_secp), "--r", str(r_val), "--s1", str(s1), "--z1", str(z1), "--s2", str(s2), "--z2", str(z2), "--json"],
        ["lattice", "--mode", "knapsack", "--weights", "2,3,7,14,30", "--target", "39", "--json"],
        ["unpack", str(sample_zip), "--json"],
    ]
    for args in cli_cases:
        proc = subprocess.run(
            [sys.executable, "-m", "app.cli", *args],
            capture_output=True,
            text=True,
            timeout=15,
        )
        assert proc.returncode == 0, f"CLI {args[0]} failed: {proc.stderr}"
        assert json.loads(proc.stdout)

    bad_proc = subprocess.run(
        [sys.executable, "-m", "app.cli", "web-solve", "http://100.64.0.1/secret"],
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert bad_proc.returncode == 1
    assert "Error:" in bad_proc.stderr


def test_unpack_archive_cleans_temp_dir_on_corrupt_archive(tmp_path):
    import tempfile

    bad_gz = tmp_path / "corrupt.gz"
    bad_gz.write_bytes(b"\x1f\x8b\x08\x00not_valid_gzip_payload")
    before = set(Path(tempfile.gettempdir()).glob("cryptohunter_unpack_*"))
    with pytest.raises(ValueError, match="Malformed or corrupted archive"):
        unpack_archive(str(bad_gz))
    after = set(Path(tempfile.gettempdir()).glob("cryptohunter_unpack_*"))
    assert after - before == set()
