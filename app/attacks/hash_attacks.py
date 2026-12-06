"""Hash identification and offline wordlist/CTF-dictionary cracking."""

import re

_HASH_LENGTH_MAP = {
    8: ["CRC32", "Adler32"],
    32: ["MD5", "NTLM", "MD4"],
    40: ["SHA1", "RIPEMD160"],
    56: ["SHA224", "SHA3-224"],
    64: ["SHA256", "SHA3-256", "BLAKE2s"],
    96: ["SHA384", "SHA3-384"],
    128: ["SHA512", "SHA3-512", "BLAKE2b"],
}

_BUILTIN_CANDIDATES = (
    "password", "123456", "12345678", "admin", "root", "letmein", "qwerty",
    "secret", "hello", "world", "flag", "ctf", "crypto", "cryptohunter",
    "test", "guest", "oracle", "cipher", "pass123", "welcome", "toor",
    "hackthebox", "tryhackme", "picoctf", "changeme", "iloveyou", "monkey",
    "dragon", "abc123", "football", "shadow", "superman", "qwerty123",
    "000000", "111111", "123123", "password1", "admin123", "root123",
)


def identify_hash(value: str) -> list[str]:
    """Identify possible hash algorithms for a given hash string."""
    stripped = value.strip()
    if not stripped:
        return []

    if stripped.startswith(("$2a$", "$2b$", "$2y$")) and len(stripped) == 60:
        return ["bcrypt"]
    if stripped.startswith("$argon2"):
        return ["Argon2"]
    if stripped.startswith("$6$"):
        return ["SHA512-crypt"]
    if stripped.startswith("$5$"):
        return ["SHA256-crypt"]
    if stripped.startswith("$1$"):
        return ["MD5-crypt"]

    if re.fullmatch(r"[0-9A-Fa-f]+", stripped):
        return list(_HASH_LENGTH_MAP.get(len(stripped), []))

    return []


def _algorithms_for_hex_length(hex_len: int) -> list[str]:
    return {
        32: ["md5", "ntlm"],
        40: ["sha1"],
        56: ["sha224"],
        64: ["sha256", "sha3_256"],
        96: ["sha384"],
        128: ["sha512", "sha3_512"],
    }.get(hex_len, [])


def crack_hash(
    value: str,
    wordlist: list[str] | None = None,
) -> dict:
    """Attempt to crack a hex hash against built-in CTF passwords and optional wordlist."""
    from app.attacks.bruteforce_attacks import bruteforce_hash

    possible = identify_hash(value.strip().lower())
    res = bruteforce_hash(value, wordlist=wordlist, use_rules=False)
    res["possible_types"] = possible
    return res
