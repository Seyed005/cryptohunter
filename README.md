# CryptoHunter

Modular Crypto & Web CTF analysis and multi-layer decoding toolkit.

## Architecture
- `app/analyzer/` — Encoding detection registry, decoder registry, English bigram/frequency scorer, and hypothesis ranker.
- `app/decoders/` & `app/detector/` — 13 deterministic encoding detectors/decoders (`ascii`, `base32`, `base58`, `base64` + URL-safe, `base85`/Ascii85, `binary`, `decimal`, `escape`, `hex`, `html`, `morse`, `octal`, `url`).
- `app/ciphers/` — Classical and XOR solvers (`caesar`, `rot13`, `rot47`, `atbash`, `vigenere`, `rail_fence`, `substitution`, `xor`).
- `app/attacks/` — Specialized cryptanalysis engines:
  - `rsa_attacks.py` (known `p,q`, CRT `dp,dq`, `dp`-leak, small `e`, Wiener, Fermat, Pollard `p-1`/`rho`, `factorint`, Common Modulus, Hastad Broadcast, Common Factor GCD, PEM public key extraction)
  - `ecc_attacks.py` (Weierstrass arithmetic, curve BSGS, Elliptic Curve Pohlig-Hellman, Smart's anomalous curve attack, ECDSA nonce reuse)
  - `lattice_attacks.py` (dynamic-precision `Decimal` LLL, Merkle-Hellman Knapsack LLL, Coppersmith univariate/stereotyped RSA small roots, Biased-Nonce ECDSA HNP)
  - `prng_attacks.py` & `dlog_attacks.py` (LCG parameter recovery, MT19937 624-word cloning, BSGS, smooth-order Pohlig-Hellman)
  - `symmetric_attacks.py` & `oracle_attacks.py` (ECB repeat detection, AES-ECB/CBC decryption, Many-Time Pad, CBC Padding Oracle, ECB Byte-at-a-Time Oracle, RSA LSB Parity Oracle, `TcpLineClient`)
  - `hash_attacks.py`, `hash_extension.py`, `bruteforce_attacks.py`, `web_attacks.py` (Hash ID, rule/charset/salted hash brute-force, MD5/SHA1/SHA256 length extension, JWT & Flask cookie cracking)
- `app/core/` — Multi-path search (`multi_path_solver.py`), file/string pipelines (`file_analyzer.py`, `multi_layer_solver.py`, `pipeline.py`), AST-based challenge dispatcher (`challenge_solver.py`), and SSRF-guarded web solver/crawler (`web_solver.py`).
- `app/extractors/` & `app/flagfinder/` — ASCII string extractor, safe archive/stego unpacker (`unpacker.py`), and configurable flag regex matcher.

## Installation & Virtual Environment Setup
Runtime requires Python 3.10+ and the dependencies in `requirements.txt`:
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```
*(Note: If using the system Python environment instead of `.venv`, ensure `sympy`, `cryptography`, `base58`, `Pillow`, and `pytest` are available in that interpreter.)*

## CLI Usage (12 Subcommands)
```bash
python cli.py solve "5047537b75727979627d"
python cli.py analyze-file challenge.bin --flag-format DUCTF --json
python cli.py auto-solve ./challenge_dir/
python cli.py rsa --n ... --e 3 --c ...
python cli.py hash 5d41402abc4b2a76b9719d911017c592
python cli.py web-solve https://ctf.example/ --crawl --max-pages 8
python cli.py web-solve http://127.0.0.1:8000/ --allow-private
python cli.py jwt "eyJ..." --brute-len 3 --charset lower
python cli.py bruteforce --hash "..." --salt "ctf_" --charset digits --max-len 4
python cli.py hash-extend --algo sha256 --sig "..." --data "user=guest" --append "&admin=1" --key-len 16
python cli.py ecc --mode smart --p ... --a ... --b ... --gx ... --gy ... --qx ... --qy ...
python cli.py lattice --mode coppersmith-rsa --n ... --e 3 --c ... --prefix "CTF{" --unknown-bytes 4
python cli.py unpack challenge.zip
```

## Security Controls & Resource Limits
- **No untrusted code execution**: `challenge_solver.py` parses `.py` challenges strictly via `ast.parse` constant/arithmetic evaluation (never `exec` or `eval`), enforcing a `65,536`-bit integer bit-length cap (`_MAX_AST_INT_BITS`) across literals, multiplication, and exponentiation (`0 <= exp <= 4096`) while rejecting boolean arithmetic.
- **SSRF & DNS-rebinding protection**: `web-solve` validates resolved IPs before opening sockets and pins the validated IP directly in the transport (`_PinnedHTTPHandler` / `_PinnedHTTPSHandler`) while preserving HTTP `Host`, HTTPS TLS SNI, and certificate hostname verification. Proxies from environment variables are bypassed (`ProxyHandler({})`), CRLF header injection is rejected, every HTTP redirect destination is re-validated (`_SafeRedirectHandler`), and non-global / loopback / private / link-local (`169.254.169.254`) / CGNAT (`100.64.0.0/10`) / multicast / reserved IPv4 and IPv6 addresses are blocked unless `--allow-private` (`allow_private=True`) is explicitly passed for authorized local CTF targets. Secondary blocked URLs during crawling are reported in `blocked_urls`.
- **Content-Type & charset safety**: `solve_web_url` and `crawl_web_url` decode text bodies using the declared HTTP charset (falling back to UTF-8) and skip decoding binary MIME payloads (`image/*`, `audio/*`, `video/*`, `font/*`, `application/octet-stream`, `application/pdf`, archives, `application/wasm`) while still analyzing response headers and cookies.
- **Archive & Image limits**: `unpacker.py` blocks ZIP-slip/TAR traversal and symlinks, enforces a `5 MB` per-file limit, `50` max files, `100:1` ZIP compression ratio limit, single-attempt decompression-bomb short-circuiting on size violations (without retrying ZIP passwords), streamed decompression for `.gz`/`.bz2`/`.xz`, depth-2 nested archive cap, a shared cumulative `20 MB` extraction budget across nested archives in `challenge_solver.py`, temporary directory cleanup on exit/errors, and a `16M` pixel limit for images.
- **Compute & memory bounds**: LLL dimension capped at `90` (`4000` digits max) and checked prior to Coppersmith polynomial expansion, Coppersmith `unknown_bytes <= 64`, RSA CRT root search capped at `4,096` combinations, brute-force rules streamed via lazy generator (`_mutate_wordlist`) and capped at `2,000,000` attempts, weak-seed span capped at `1,000,000`, `string_extractor` capped at `10 MB`, and `web-solve` capped at `2 MB` per response and `50` crawled pages.

## Known Limitations
- Interactive oracle solvers (`cbc_padding_oracle`, `ecb_byte_at_a_time`, `rsa_lsb_oracle`, `TcpLineClient`) are Python library primitives and are not yet exposed as standalone CLI subcommands for arbitrary custom prompt formats.
- `pip check` on a shared OS Python with unrelated system packages may report system-wide conflicts; use an isolated `.venv` with `requirements.txt` for clean dependency verification.
- Smart's anomalous attack applies only when `#E(Fp) == p` over prime `p >= 5`; Coppersmith univariate roots are effective for small exponents (`e <= 5`) and small unknown bounds (`X < N^(1/e)`).

## Verification & Testing
Use the project `.venv` Python (`source .venv/bin/activate` or `.venv/bin/python`) for isolated verification:
```bash
.venv/bin/python -m pytest -q
.venv/bin/python -m compileall -q app
.venv/bin/python -m pip check
.venv/bin/python cli.py --help
.venv/bin/python -m app.cli --help
```
